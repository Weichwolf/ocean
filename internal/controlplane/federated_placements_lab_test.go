//go:build e2e

package controlplane

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Weichwolf/ocean/internal/arm"
	"github.com/Weichwolf/ocean/internal/federation"
	"github.com/Weichwolf/ocean/internal/identity"
	"github.com/Weichwolf/ocean/internal/network"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func TestSeedFederatedPlacementLab(t *testing.T) {
	farm := os.Getenv("OCEAN_E2E_PLACEMENT_FARM")
	if farm == "" {
		t.Skip("requires a disposable target farm")
	}
	r := openLabRegionAt(t, farm)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var grant federation.PlacementGrant
	if err := json.NewDecoder(os.Stdin).Decode(&grant); err != nil {
		t.Fatal(err)
	}
	scope := arm.SubscriptionScope{TenantID: grant.TargetTenant, SubscriptionID: grant.TargetSubscription}
	parent, subnetName, ok := arm.SubnetParent(scope, grant.Subnet)
	if !ok || parent.Group != grant.ResourceGroup {
		t.Fatal("invalid disposable subnet")
	}
	sub := identity.Subscription{TenantID: scope.TenantID, SubscriptionID: scope.SubscriptionID, DisplayName: "Federated placement lab"}
	if !sub.Valid(scope.TenantID) {
		t.Fatal("invalid disposable subscription")
	}
	_, key := r.tenantKeys(scope.TenantID)
	seeded, err := r.client.Txn(ctx).If(clientv3.Compare(clientv3.Version(key), "=", 0)).Then(putJSON(key, sub)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	if !seeded.Succeeded {
		current, err := r.lookupSubscription(ctx, scope.TenantID)
		if err != nil || current == nil || current.SubscriptionID != sub.SubscriptionID || current.DisplayName != sub.DisplayName {
			t.Fatalf("the subscription belongs to another fixture: %v", err)
		}
	}
	if _, _, err := r.PutGroup(ctx, scope, arm.Group{Name: grant.ResourceGroup, Location: farm, Tags: map[string]string{}}, "placement-lab"); err != nil {
		t.Fatal(err)
	}
	properties, err := json.Marshal(network.VNetProperties{AddressSpace: network.AddressSpace{Prefixes: []string{grant.Prefix.String()}},
		ProvisioningState: arm.OperationSucceeded, Subnets: []network.Subnet{{ID: grant.Subnet, Name: subnetName, Type: network.SubnetType,
			Properties: network.SubnetProperties{AddressPrefix: grant.Prefix.String(), Delegations: []network.SubnetDelegation{{Name: "containers",
				Properties: network.SubnetDelegationProperties{ServiceName: network.ContainerDelegationService}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := r.PutInventoryResource(ctx, scope, arm.InventoryResource{Address: parent, APIVersion: network.VNetAPIVersion,
		Location: farm, ProvisioningState: arm.OperationSucceeded, Properties: properties, CreatedAt: now, ChangedAt: now}); err != nil {
		t.Fatal(err)
	}
}
