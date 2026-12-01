//go:build e2e

package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/rack"
)

type rackSiteFixture struct {
	RegionConfig string `json:"regionConfig"`
	ApprovedHost string `json:"approvedHost"`
	RejectedHost string `json:"rejectedHost"`
	SSHUser      string `json:"sshUser"`
	SSHKey       string `json:"sshKey"`
	KnownHosts   string `json:"knownHosts"`
}

func TestRackSiteInstallAndJoin(t *testing.T) {
	path := os.Getenv("OCEAN_E2E_RACK_SITE")
	if path == "" {
		t.Skip("provide a disposable rack site fixture")
	}
	fixture, err := config.Load(path, rackSiteFixture{})
	if err != nil || !identifier.MatchString(fixture.ApprovedHost) || !identifier.MatchString(fixture.RejectedHost) ||
		fixture.ApprovedHost == fixture.RejectedHost || !identifier.MatchString(fixture.SSHUser) ||
		!filepath.IsAbs(fixture.RegionConfig) || !filepath.IsAbs(fixture.SSHKey) || !filepath.IsAbs(fixture.KnownHosts) {
		t.Fatal("configure a regional rack, two distinct disposable hosts and a pinned SSH identity")
	}
	settings, err := config.Load(fixture.RegionConfig, settings{})
	if err != nil || settings.Region == nil || settings.Region.RackProvisioning == nil || settings.Region.RackProvisioning.Installation == nil {
		t.Fatal("the site region requires the rack installation profile")
	}
	region, err := openRegion(*settings.Region)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = region.close() })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	cfg := region.rack.cfg
	feed, err := rack.LoadInventory(cfg.InventoryFile, cfg.SignatureFile, cfg.PublicKeyFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	approved := rackSiteAsset(t, feed, fixture.ApprovedHost)
	rejected := rackSiteAsset(t, feed, fixture.RejectedHost)
	policy := cfg.Racks[approved.Rack]
	if _, ok := cfg.Racks[approved.Rack]; !ok || region.rack.bmcs[rejected.Rack] == nil {
		t.Fatal("both site fixtures must use configured rack policies")
	}
	if err := region.rack.bmcs[approved.Rack].Verify(ctx, approved); err != nil {
		t.Fatal(err)
	}
	if err := region.rack.bmcs[rejected.Rack].Verify(ctx, rejected); !errors.Is(err, rack.ErrSystemMismatch) {
		t.Fatalf("the rejected fixture must present a distinct hardware identity: %v", err)
	}
	assertNoRackJoin(t, ctx, region, approved.HostID)
	assertNoRackJoin(t, ctx, region, rejected.HostID)
	started := time.Now()
	var address netip.Prefix
	var allocation string
	ssh := func(command string) (string, error) {
		attempt, stop := context.WithTimeout(ctx, 12*time.Second)
		defer stop()
		data, err := exec.CommandContext(attempt, "ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
			"-o", "ConnectTimeout=3", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "UserKnownHostsFile="+fixture.KnownHosts, "-i", fixture.SSHKey, "-l", fixture.SSHUser, address.Addr().String(), command).Output()
		return strings.TrimSpace(string(data)), err
	}
	ready := func() (string, error) {
		assignment, revision, err := region.loadRackAssignment(ctx, approved, policy)
		if err != nil {
			return "", err
		}
		if revision == 0 || !assignment.DNSPublished {
			return "", errors.New("waiting for the approved rack reservation")
		}
		deployment, _, err := region.loadRackDeployment(ctx, region.rackKey("deployments", approved.HostID))
		if err != nil {
			return "", err
		}
		if !deployment.ActivationAccepted || !deployment.EnrollmentReleased || deployment.ProfileDigest != region.rackDeploymentProfile(policy) {
			return "", errors.New("waiting for the approved installation")
		}
		bound, host, _, err := region.Enrollment(ctx, approved.HostID)
		if err != nil {
			return "", err
		}
		if bound == nil || host == nil {
			return "", errors.New("waiting for qualified enrollment")
		}
		if bound.Address != assignment.Address.Addr().String() || bound.MAC != approved.BootMAC || bound.TokenSHA256 != deployment.CredentialDigest ||
			host.Cell != policy.Cell || host.Pool != policy.Pool || host.Report.OSVersion != "13" {
			t.Fatal("the site host does not match the approved hardware, installation or placement")
		}
		if allocation != "" && (allocation != deployment.ID || address != assignment.Address) {
			t.Fatal("the site host changed allocation or address during reboot")
		}
		address, allocation = assignment.Address, deployment.ID
		return rackGuestBoot(ssh, address)
	}
	first := awaitRackGuest(t, ctx, ready)
	initial := time.Since(started)
	current, reboot := rebootRackGuest(t, ctx, first, ssh, ready)
	node, err := region.rack.ironic.VerifiedNode(ctx, approved)
	if err != nil || node.State != "active" || node.Instance != allocation {
		t.Fatalf("Ironic did not retain the installed allocation: %v", err)
	}
	if got := rackSiteLookup(t, ctx, cfg.DNS.Server, approved.HostID+"."+policy.DNSZone); got != address.Addr().String() {
		t.Fatal("authoritative DNS does not resolve the approved host to its assigned address")
	}
	rejectedPolicy := cfg.Racks[rejected.Rack]
	if _, revision, err := region.loadRackAssignment(ctx, rejected, rejectedPolicy); err != nil || revision != 0 ||
		rackSiteLookup(t, ctx, cfg.DNS.Server, rejected.HostID+"."+rejectedPolicy.DNSZone) != "" {
		t.Fatalf("the mismatched host received a reservation or DNS record: %v", err)
	}
	assertNoRackJoin(t, ctx, region, rejected.HostID)
	evidence, err := json.MarshalIndent(map[string]any{"backend": "rack", "observationToReadyMilliseconds": initial.Milliseconds(),
		"diskRebootToReadyMilliseconds": reboot.Milliseconds(), "certificateSHA256": strings.Fields(current[1])[0],
		"agentPackageVersion": current[2], "matchingAllocation": true, "rejectedHardwareAbsent": true}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("OCEAN_E2E_RACK_EVIDENCE"); path != "" {
		writeRackLabFile(t, filepath.Dir(path), filepath.Base(path), append(evidence, '\n'))
	}
}

func rackSiteAsset(t *testing.T, feed rack.Inventory, host string) rack.Asset {
	t.Helper()
	for _, asset := range feed.Assets {
		if asset.HostID == host {
			return asset
		}
	}
	t.Fatalf("the signed inventory omits test host %q", host)
	return rack.Asset{}
}

func rackSiteLookup(t *testing.T, ctx context.Context, server netip.AddrPort, name string) string {
	t.Helper()
	data, err := exec.CommandContext(ctx, "dig", "@"+server.Addr().String(), "-p", strconv.Itoa(int(server.Port())),
		"+norecurse", "+time=2", "+tries=1", "+short", "A", strings.TrimSuffix(name, ".")+".").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}
