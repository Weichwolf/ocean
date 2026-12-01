package georecovery

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
)

type AuthorityConnection struct {
	Origin          string `json:"origin"`
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
}

type AuthorityClient struct {
	origin   string
	identity principal
	client   *http.Client
}

func OpenAuthority(config AuthorityConnection) (AuthorityClient, error) {
	address, err := url.Parse(config.Origin)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil || address.Path != "" ||
		address.RawQuery != "" || address.Fragment != "" {
		return AuthorityClient{}, errors.New("the writer authority requires a verified HTTPS origin")
	}
	certificate, err := tls.LoadX509KeyPair(config.CertificateFile, config.KeyFile)
	if err != nil {
		return AuthorityClient{}, fmt.Errorf("read the farm certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || len(leaf.URIs) != 1 {
		return AuthorityClient{}, errors.New("invalid writer authority farm certificate")
	}
	identity := farmPrincipal(leaf.URIs[0].String())
	if identity.farm == "" {
		return AuthorityClient{}, errors.New("invalid writer authority farm identity")
	}
	ca, err := os.ReadFile(config.CAFile)
	if err != nil {
		return AuthorityClient{}, fmt.Errorf("read the writer authority CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return AuthorityClient{}, errors.New("no writer authority certificates were loaded")
	}
	transport := &http.Transport{MaxResponseHeaderBytes: 16 << 10, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate}}}
	return AuthorityClient{origin: config.Origin, identity: identity, client: &http.Client{Timeout: 6 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c AuthorityClient) replication(ctx context.Context, volume Volume, target string) (replicationTrust, error) {
	trust, err := readAuthority(ctx, c, volume, "/targets/"+target, replicationTrust{})
	if err != nil {
		return replicationTrust{}, err
	}
	if !trust.State.validFor(volume) || len(trust.SourceKey) != ed25519.PublicKeySize || len(trust.TargetKey) != ed25519.PublicKeySize {
		return replicationTrust{}, ErrProof
	}
	return trust, nil
}

func (c AuthorityClient) state(ctx context.Context, volume Volume) (State, error) {
	state, err := readAuthority(ctx, c, volume, "", State{})
	if err != nil {
		return State{}, err
	}
	if !state.validFor(volume) {
		return State{}, ErrProof
	}
	return state, nil
}

func (s State) validFor(volume Volume) bool {
	return s.Volume == volume && s.Writer.valid() && s.Epoch > 0
}

func readAuthority[T any](ctx context.Context, c AuthorityClient, volume Volume, suffix string, defaults T) (T, error) {
	endpoint := c.origin + "/ocean/recovery/v1/tenants/" + volume.Tenant + "/subscriptions/" + volume.Subscription +
		"/volumes/" + volume.ID + suffix
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return defaults, err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return defaults, fmt.Errorf("read writer authority: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return defaults, fmt.Errorf("writer authority returned HTTP %d", response.StatusCode)
	}
	return config.Decode(io.LimitReader(response.Body, 16<<10), defaults)
}
