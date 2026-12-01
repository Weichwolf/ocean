package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Weichwolf/ocean/internal/arm"
	"github.com/Weichwolf/ocean/internal/federation"
	"github.com/Weichwolf/ocean/internal/network"
	"github.com/Weichwolf/ocean/internal/workload"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func (r *Region) reconcileFederatedPlacements(ctx context.Context, logger *slog.Logger) {
	prefix := federation.PlacementQueuePrefix(r.root)
	end, cursor := clientv3.GetPrefixRangeEnd(prefix), prefix
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 3*time.Second)
		page, err := r.client.Get(read, cursor, clientv3.WithRange(end), clientv3.WithLimit(16), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("read federated placements", "error", err)
			}
		} else {
			for _, row := range page.Kvs {
				if ctx.Err() != nil {
					return
				}
				key := federation.PlacementsPrefix(r.root) + strings.TrimPrefix(string(row.Key), prefix)
				work, cancel := context.WithTimeout(ctx, 6*time.Second)
				allocation, err := r.client.Get(work, key)
				if err == nil && len(allocation.Kvs) == 1 {
					current := allocation.Kvs[0]
					err = r.reconcileFederatedPlacement(work, key, current.Value, current.ModRevision)
				}
				cancel()
				if err != nil && ctx.Err() == nil {
					logger.Warn("federated placement will retry", "allocation", string(row.Key), "error", err)
				}
			}
			cursor = prefix
			if page.More {
				cursor = string(page.Kvs[len(page.Kvs)-1].Key) + "\x00"
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Region) federatedPlacementAuthority(ctx context.Context, record federation.PlacementRecord) (federation.PlacementGrant, []clientv3.Cmp, error) {
	var grant federation.PlacementGrant
	grantsKey := federation.PlacementGrantsKey(r.root)
	pair := r.root + "/federation/pairs/" + record.Home
	pathPrefix := r.root + "/federation/paths/" + record.Home + "/"
	result, err := r.client.Txn(ctx).If(clientv3.Compare(clientv3.Version(pair), ">", 0)).
		Then(clientv3.OpGet(grantsKey), clientv3.OpGet(pathPrefix, clientv3.WithPrefix(), clientv3.WithLimit(2))).Commit()
	if err != nil || !result.Succeeded {
		return grant, nil, err
	}
	grants := result.Responses[0].GetResponseRange().Kvs
	paths := result.Responses[1].GetResponseRange().Kvs
	if len(grants) != 1 || len(paths) == 0 {
		return grant, nil, nil // Preserve existing replicas when their authority is unreachable.
	}
	var catalogue map[string]federation.PlacementGrant
	if json.Unmarshal(grants[0].Value, &catalogue) != nil || !record.Intent.Matches(catalogue[record.Intent.Grant], record.Home) {
		return grant, nil, errors.New("the allocation's target grant does not match its authority")
	}
	for _, path := range paths {
		if path.Lease != 0 {
			return catalogue[record.Intent.Grant], []clientv3.Cmp{
				clientv3.Compare(clientv3.ModRevision(grantsKey), "=", grants[0].ModRevision),
				clientv3.Compare(clientv3.Version(pair), ">", 0),
				clientv3.Compare(clientv3.ModRevision(string(path.Key)), "=", path.ModRevision),
			}, nil
		}
	}
	return grant, nil, nil
}

func (r *Region) reconcileFederatedPlacement(ctx context.Context, key string, data []byte, revision int64) error {
	var record federation.PlacementRecord
	if json.Unmarshal(data, &record) != nil || !record.Valid(r.root, key) {
		return errors.New("invalid federated allocation")
	}
	if !record.Counted {
		return nil
	}
	grant, conditions, err := r.federatedPlacementAuthority(ctx, record)
	if err != nil || len(conditions) == 0 {
		return err
	}
	scope := arm.SubscriptionScope{TenantID: grant.TargetTenant, SubscriptionID: grant.TargetSubscription}
	digest := sha256.Sum256([]byte(key))
	name := fmt.Sprintf("ocean-geo-%x", digest[:16])
	address := arm.ResourceAddress{Group: grant.ResourceGroup, Path: workload.ContainerGroupType + "/" + name}
	if !validScope(scope) || !address.Valid() {
		return errors.New("the allocation has an invalid local scope")
	}
	spread := sha256.Sum256([]byte(record.Intent.Grant))
	binding := replicaAdmission{spreadSet: fmt.Sprintf("geo-%x", spread[:16]), key: key, revision: revision, conditions: conditions}
	_, child, operation, childRevision, err := r.readContainer(ctx, scope, address)
	if err != nil {
		return err
	}
	childKey := r.containerKey(scope, address)
	actor := "ocean-federation-" + record.Home
	if operation != nil && child.Reservation.SpreadSet != binding.spreadSet {
		return errors.New("the allocated container name conflicts with a regional resource")
	}
	if record.Intent.Mode == federation.Retire {
		if operation == nil {
			return r.finishFederatedRetirement(ctx, binding, record, childKey)
		}
		_, err := r.mutateContainerGroup(ctx, scope, actor, address, "delete", binding)
		return ignoreFederatedWorkloadContention(err)
	}
	if operation == nil {
		return r.admitFederatedPlacement(ctx, binding, record, grant, scope, address, name, actor)
	}
	if !grant.Prefix.Contains(child.Reservation.PrivateIPv4) || child.Volume != nil {
		return errors.New("the managed allocation is outside the approved stateless network")
	}
	wanted, command := workload.Running, "start"
	if record.Intent.Mode == federation.Standby {
		wanted, command = workload.Stopped, "stop"
	}
	if operation.Status != arm.OperationInProgress && (child.Desired != wanted || child.Observed == workload.Failed) {
		_, err := r.mutateContainerGroup(ctx, scope, actor, address, command, binding)
		return ignoreFederatedWorkloadContention(err)
	}
	state := federation.PlacementPending
	var endpoint netip.AddrPort
	var cpu *federation.PlacementCPU
	if child.Observed == wanted && child.Desired == wanted && operation.Status == arm.OperationSucceeded {
		state = federation.PlacementReserved
		if wanted == workload.Running {
			state, endpoint = federation.PlacementReady, netip.AddrPortFrom(child.Reservation.PrivateIPv4, uint16(child.Port))
		}
		live := r.hostKey("live", child.Reservation.HostID)
		drain := r.hostKey("drain", child.Reservation.HostID)
		snapshot, err := r.client.Txn(ctx).Then(clientv3.OpGet(live), clientv3.OpGet(drain, clientv3.WithCountOnly())).Commit()
		if err != nil {
			return err
		}
		liveness := snapshot.Responses[0].GetResponseRange().Kvs
		if len(liveness) != 1 || liveness[0].Lease == 0 || snapshot.Responses[1].GetResponseRange().Count != 0 {
			state, endpoint = federation.PlacementBlocked, netip.AddrPort{}
		} else {
			binding.conditions = append(binding.conditions, clientv3.Compare(clientv3.ModRevision(live), "=", liveness[0].ModRevision),
				clientv3.Compare(clientv3.Version(drain), "=", 0))
			if state == federation.PlacementReady && record.Intent.CPUWindow != 0 {
				cpu = r.federatedCPU(ctx, scope, address, record.Intent.CPUWindow, child.Reservation.Resources.CPUMillis)
			}
		}
	}
	return r.publishFederatedPlacement(ctx, binding, record, state, endpoint, cpu, childKey, childRevision)
}

func (r *Region) federatedCPU(ctx context.Context, scope arm.SubscriptionScope, address arm.ResourceAddress, window int, limit int64) *federation.PlacementCPU {
	if r.telemetry == nil || limit <= 0 {
		return nil
	}
	now := time.Now().UTC()
	rows, err := r.TelemetrySamples(ctx, scope, "", address, now.Add(-time.Duration(window)*time.Second), now, 512)
	if err != nil {
		return nil
	}
	var observation federation.PlacementCPU
	for _, row := range rows {
		if row.Usage == nil {
			continue
		}
		if observation.Samples == 0 {
			observation.First = row.Time
		} else if row.Time.Sub(observation.Last) > 4*time.Second {
			return nil
		}
		observation.Last = row.Time
		observation.Samples++
		observation.Percent += row.Usage.CPUMillis
	}
	if observation.Samples < 2 {
		return nil
	}
	observation.Percent = math.Min(100, 100*observation.Percent/float64(observation.Samples)/float64(limit))
	if now.Sub(observation.Last) > 4*time.Second || !observation.Fresh(now, window) {
		return nil
	}
	return &observation
}

func (r *Region) admitFederatedPlacement(ctx context.Context, binding replicaAdmission, record federation.PlacementRecord,
	grant federation.PlacementGrant, scope arm.SubscriptionScope, address arm.ResourceAddress, name, actor string) error {
	parent, subnetName, ok := arm.SubnetParent(scope, grant.Subnet)
	if !ok || !strings.EqualFold(parent.Group, address.Group) {
		return errors.New("the allocation subnet is outside the delegated resource group")
	}
	subscription, err := r.lookupSubscription(ctx, scope.TenantID)
	if err != nil {
		return err
	}
	if subscription == nil || subscription.SubscriptionID != scope.SubscriptionID || !subscription.Valid(scope.TenantID) {
		return r.publishFederatedPlacement(ctx, binding, record, federation.PlacementBlocked, netip.AddrPort{}, nil, r.containerKey(scope, address), 0)
	}
	vnetKey := r.inventoryPrefix(scope) + parent.Key()
	vnets, err := r.client.Get(ctx, vnetKey)
	if err != nil {
		return err
	}
	if len(vnets.Kvs) != 1 {
		return r.publishFederatedPlacement(ctx, binding, record, federation.PlacementBlocked, netip.AddrPort{}, nil, r.containerKey(scope, address), 0)
	}
	_, subnet, err := decodeSubnet(vnets.Kvs[0].Value, parent.Key(), subnetName)
	if err != nil {
		return err
	}
	prefixes, err := subnet.Properties.Prefixes()
	if err != nil || len(prefixes) != 1 || prefixes[0] != grant.Prefix || !subnet.Properties.HasDelegation(network.ContainerDelegationService) {
		return r.publishFederatedPlacement(ctx, binding, record, federation.PlacementBlocked, netip.AddrPort{}, nil, r.containerKey(scope, address), 0)
	}
	group := grant.Group(r.name, name)
	if err := group.Validate(name); err != nil {
		return err
	}
	_, _, _, err = r.createContainerGroup(ctx, scope, actor, address, group, binding,
		clientv3.Compare(clientv3.ModRevision(vnetKey), "=", vnets.Kvs[0].ModRevision))
	if errors.Is(err, arm.ErrContainerQuota) || errors.Is(err, arm.ErrContainerCapacity) || errors.Is(err, arm.ErrGroupMissing) ||
		errors.Is(err, arm.ErrLinkedResourceMissing) || errors.Is(err, arm.ErrGroupInUse) {
		return r.publishFederatedPlacement(ctx, binding, record, federation.PlacementBlocked, netip.AddrPort{}, nil, r.containerKey(scope, address), 0)
	}
	return ignoreFederatedWorkloadContention(err)
}

func ignoreFederatedWorkloadContention(err error) error {
	if errors.Is(err, arm.ErrContainerBusy) || errors.Is(err, arm.ErrContainerMissing) {
		return nil
	}
	return err
}

func (r *Region) publishFederatedPlacement(ctx context.Context, binding replicaAdmission, record federation.PlacementRecord,
	state string, endpoint netip.AddrPort, cpu *federation.PlacementCPU, childKey string, childRevision int64) error {
	unchangedCPU := record.CPU == nil && cpu == nil || record.CPU != nil && cpu != nil && *record.CPU == *cpu
	if record.State == state && record.Endpoint == endpoint && unchangedCPU {
		return nil
	}
	record.State, record.Endpoint, record.ChangedAt = state, endpoint, time.Now().UTC()
	record.CPU = cpu
	conditions := append(binding.conditions, clientv3.Compare(clientv3.ModRevision(binding.key), "=", binding.revision),
		clientv3.Compare(clientv3.ModRevision(childKey), "=", childRevision))
	_, err := r.client.Txn(ctx).If(conditions...).Then(putJSON(binding.key, record)).Commit()
	return err
}

func (r *Region) finishFederatedRetirement(ctx context.Context, binding replicaAdmission, record federation.PlacementRecord, childKey string) error {
	usageKey := federation.PlacementUsageKey(r.root, record.Intent.Grant)
	usage, err := r.client.Get(ctx, usageKey)
	if err != nil {
		return err
	}
	if len(usage.Kvs) != 1 {
		return errors.New("federated allocation has no quota reservation")
	}
	count, err := strconv.Atoi(string(usage.Kvs[0].Value))
	if err != nil || count <= 0 {
		return errors.New("invalid federated allocation quota usage")
	}
	record.Counted, record.State, record.Endpoint, record.ChangedAt = false, federation.PlacementRetired, netip.AddrPort{}, time.Now().UTC()
	record.CPU = nil
	conditions := append(binding.conditions, clientv3.Compare(clientv3.ModRevision(binding.key), "=", binding.revision),
		clientv3.Compare(clientv3.ModRevision(usageKey), "=", usage.Kvs[0].ModRevision), clientv3.Compare(clientv3.Version(childKey), "=", 0))
	queue := federation.PlacementQueuePrefix(r.root) + record.Home + "/" + record.ID
	_, err = r.client.Txn(ctx).If(conditions...).Then(putJSON(binding.key, record), clientv3.OpPut(usageKey, strconv.Itoa(count-1)),
		clientv3.OpDelete(queue)).Commit()
	return err
}
