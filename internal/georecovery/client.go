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
	origin string
	client *http.Client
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
	return AuthorityClient{origin: config.Origin, client: &http.Client{Timeout: 6 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c AuthorityClient) replication(ctx context.Context, volume Volume, target string) (replicationTrust, error) {
	var empty replicationTrust
	endpoint := c.origin + "/ocean/recovery/v1/tenants/" + volume.Tenant + "/subscriptions/" + volume.Subscription +
		"/volumes/" + volume.ID + "/targets/" + target
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return empty, err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return empty, fmt.Errorf("read replica authorization: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return empty, fmt.Errorf("replica authorization returned HTTP %d", response.StatusCode)
	}
	trust, err := config.Decode(io.LimitReader(response.Body, 16<<10), empty)
	if err != nil || trust.State.Volume != volume || !trust.State.Writer.valid() || trust.State.Epoch < 1 ||
		len(trust.SourceKey) != ed25519.PublicKeySize || len(trust.TargetKey) != ed25519.PublicKeySize {
		return empty, ErrProof
	}
	return trust, nil
}
