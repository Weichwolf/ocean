package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Weichwolf/ocean/internal/arm"
	"github.com/Weichwolf/ocean/internal/federation"
	"github.com/Weichwolf/ocean/internal/workload"
	clientv3 "go.etcd.io/etcd/client/v3"
)

type geoReplicaSet struct {
	ID        string                         `json:"id"`
	Scope     arm.SubscriptionScope          `json:"scope"`
	Address   arm.ResourceAddress            `json:"address"`
	Spec      workload.GeoReplicaSetSpec     `json:"spec"`
	Slots     []federation.OutboundPlacement `json:"slots"`
	Sent      bool                           `json:"sent"`
	Deleting  bool                           `json:"deleting"`
	Created   time.Time                      `json:"created"`
	Operation arm.Operation                  `json:"operation"`
}

type geoReplicaMember struct {
	ID       string `json:"id"`
	Farm     string `json:"farm"`
	Mode     string `json:"mode"`
	State    string `json:"state"`
	Endpoint string `json:"endpoint,omitempty"`
}

func (r *Region) geoReplicaSetsRoot() string { return r.root + "/geo-replica-sets/" }

func (r *Region) geoReplicaSetsPrefix(scope arm.SubscriptionScope, group string) string {
	return r.geoReplicaSetsRoot() + scope.TenantID + "/" + scope.SubscriptionID + "/" + strings.ToLower(group) + "/"
}

func (r *Region) geoReplicaSetKey(scope arm.SubscriptionScope, address arm.ResourceAddress) string {
	return r.geoReplicaSetsPrefix(scope, address.Group) + strings.ToLower(address.Path)
}

func geoSlots(set geoReplicaSet) []federation.OutboundPlacement {
	var slots []federation.OutboundPlacement
	for _, target := range set.Spec.Properties.Targets {
		for index := range target.Replicas + target.Standby {
			digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", set.ID, target.Farm, index)))
			slots = append(slots, federation.OutboundPlacement{ID: fmt.Sprintf("%x", digest[:16]), Target: target.Farm,
				Intent: federation.PlacementIntent{Tenant: set.Scope.TenantID, Subscription: set.Scope.SubscriptionID,
					Grant: target.Grant, Generation: 1, Mode: federation.Standby}})
		}
	}
	return slots
}

func (r *Region) decodeGeoReplicaSet(key string, data []byte) (geoReplicaSet, error) {
	var set geoReplicaSet
	if json.Unmarshal(data, &set) != nil || !validScope(set.Scope) || !set.Address.Valid() ||
		r.geoReplicaSetKey(set.Scope, set.Address) != key || set.Spec.Validate(r.name) != nil || !identifier.MatchString(set.ID) {
		return set, errors.New("invalid geo replica set record")
	}
	wanted := geoSlots(set)
	if len(wanted) != len(set.Slots) {
		return set, errors.New("missing geo replica set slots")
	}
	for index, slot := range set.Slots {
		expected := wanted[index]
		expected.Intent.Mode, expected.Intent.Generation = slot.Intent.Mode, slot.Intent.Generation
		if slot != expected || slot.Intent.Generation < 1 ||
			!slices.Contains([]string{federation.Active, federation.Standby, federation.Retire}, slot.Intent.Mode) ||
			slot.Intent.Mode == federation.Retire && !set.Deleting {
			return set, errors.New("invalid geo replica set slot")
		}
	}
	return set, nil
}

func geoProjection(set geoReplicaSet, state string, members []geoReplicaMember, now time.Time) arm.InventoryResource {
	if members == nil {
		members = []geoReplicaMember{}
	}
	body, _ := json.Marshal(map[string]any{"provisioningState": state, "availabilityTier": "GeoRedundant", "scalingMode": "Fixed",
		"targets": set.Spec.Properties.Targets, "members": members})
	return arm.InventoryResource{Address: set.Address, APIVersion: workload.GeoReplicaSetAPIVersion, Location: set.Spec.Location,
		ProvisioningState: state, Properties: body, CreatedAt: set.Created, ChangedAt: now}
}

func sameGeoCapacity(a, b workload.GeoReplicaSetSpec) bool {
	left, right := a.Properties.Targets, b.Properties.Targets
	if len(left) != len(right) {
		return false
	}
	for index, target := range left {
		other := right[index]
		if target.Farm != other.Farm || target.Grant != other.Grant || target.Replicas+target.Standby != other.Replicas+other.Standby {
			return false
		}
	}
	return true
}

func (r *Region) approvedGeoTargets(ctx context.Context, spec workload.GeoReplicaSetSpec) ([]clientv3.Cmp, error) {
	key := r.root + "/federation/policy"
	response, err := r.client.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	var policy federation.Policy
	if len(response.Kvs) != 1 || json.Unmarshal(response.Kvs[0].Value, &policy) != nil || policy.Farm != r.name {
		return nil, arm.ErrGeoTarget
	}
	guards := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", response.Kvs[0].ModRevision)}
	for _, target := range spec.Properties.Targets {
		if _, ok := policy.Peers[target.Farm]; !ok {
			return nil, arm.ErrGeoTarget
		}
		pair := r.root + "/federation/pairs/" + target.Farm
		found, err := r.client.Get(ctx, pair, clientv3.WithCountOnly())
		if err != nil {
			return nil, err
		}
		if found.Count != 1 {
			return nil, arm.ErrGeoTarget
		}
		guards = append(guards, clientv3.Compare(clientv3.Version(pair), ">", 0))
	}
	return guards, nil
}

func (r *Region) PutGeoReplicaSet(ctx context.Context, scope arm.SubscriptionScope, actor string, address arm.ResourceAddress,
	spec workload.GeoReplicaSetSpec) (arm.InventoryResource, *arm.Operation, error) {
	var empty arm.InventoryResource
	if !validScope(scope) || !address.Valid() || spec.Validate(r.name) != nil {
		return empty, nil, workload.ErrInvalidGeoReplicaSet
	}
	key, groupKey := r.geoReplicaSetKey(scope, address), r.groupPrefix(scope)+strings.ToLower(address.Group)
	inventory := r.inventoryPrefix(scope) + address.Key()
	for range 8 {
		guards, err := r.approvedGeoTargets(ctx, spec)
		if err != nil {
			return empty, nil, err
		}
		read, err := r.client.Txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(groupKey), clientv3.OpGet(inventory)).Commit()
		if err != nil {
			return empty, nil, err
		}
		groups := read.Responses[1].GetResponseRange().Kvs
		if len(groups) != 1 {
			return empty, nil, arm.ErrGroupMissing
		}
		group, err := decodeGroup(groups[0].Value, strings.ToLower(address.Group))
		if err != nil || group.DeleteOperation != "" {
			return empty, nil, errors.Join(arm.ErrGroupDeleting, err)
		}
		address.Group = group.Name
		now := time.Now().UTC()
		set := geoReplicaSet{ID: operationID(), Scope: scope, Address: address, Spec: spec, Created: now}
		var revision int64
		rows, views := read.Responses[0].GetResponseRange().Kvs, read.Responses[2].GetResponseRange().Kvs
		if len(rows) == 1 {
			set, err = r.decodeGeoReplicaSet(key, rows[0].Value)
			if err != nil || len(views) != 1 {
				return empty, nil, errors.Join(errors.New("geo replica set inventory is unavailable"), err)
			}
			if set.Deleting {
				return empty, nil, arm.ErrContainerBusy
			}
			if reflect.DeepEqual(set.Spec, spec) {
				view, err := decodeInventoryResource(views[0].Value, address.Key())
				return view, &set.Operation, err
			}
			if set.Operation.Status == arm.OperationInProgress {
				return empty, nil, arm.ErrContainerBusy
			}
			if !sameGeoCapacity(set.Spec, spec) {
				return empty, nil, arm.ErrReplicaSetChanged
			}
			revision, set.Spec = rows[0].ModRevision, spec
		} else {
			if len(views) != 0 {
				return empty, nil, arm.ErrReplicaSetChanged
			}
			set.Slots = geoSlots(set)
			guards = append(guards, clientv3.Compare(clientv3.Version(inventory), "=", 0))
		}
		set.Operation = arm.Operation{ID: operationID(), Kind: "ConfigureGeoReplicaSet", Group: group.Name, Actor: actor,
			Status: arm.OperationInProgress, StartedAt: now}
		view := geoProjection(set, "Updating", nil, now)
		guards = append(guards, clientv3.Compare(clientv3.ModRevision(key), "=", revision),
			clientv3.Compare(clientv3.ModRevision(groupKey), "=", groups[0].ModRevision))
		done, err := r.client.Txn(ctx).If(guards...).Then(putJSON(key, set), putJSON(inventory, view),
			putJSON(r.operationKey(scope, set.Operation.ID), set.Operation), r.geoAudit(set, "write", now)).Commit()
		if err != nil || done.Succeeded {
			return view, &set.Operation, err
		}
	}
	return empty, nil, arm.ErrContainerBusy
}

func (r *Region) DeleteGeoReplicaSet(ctx context.Context, scope arm.SubscriptionScope, actor string, address arm.ResourceAddress) (*arm.Operation, error) {
	key := r.geoReplicaSetKey(scope, address)
	for range 8 {
		read, err := r.client.Get(ctx, key)
		if err != nil || len(read.Kvs) == 0 {
			return nil, err
		}
		set, err := r.decodeGeoReplicaSet(key, read.Kvs[0].Value)
		if err != nil || set.Deleting {
			return &set.Operation, err
		}
		now := time.Now().UTC()
		var writes []clientv3.Op
		if set.Operation.Status == arm.OperationInProgress {
			previous := set.Operation
			previous.Status, previous.FinishedAt = arm.OperationFailed, &now
			previous.Error = &arm.OperationError{Code: "Superseded", Message: "The tenant requested deletion."}
			writes = append(writes, putJSON(r.operationKey(scope, previous.ID), previous))
		}
		set.Deleting = true
		set.Operation = arm.Operation{ID: operationID(), Kind: "DeleteGeoReplicaSet", Group: set.Address.Group, Actor: actor,
			Status: arm.OperationInProgress, StartedAt: now}
		writes = append(writes, putJSON(key, set), putJSON(r.operationKey(scope, set.Operation.ID), set.Operation),
			putJSON(r.inventoryPrefix(scope)+address.Key(), geoProjection(set, "Deleting", nil, now)), r.geoAudit(set, "delete", now))
		commit, err := r.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(key), "=", read.Kvs[0].ModRevision)).Then(writes...).Commit()
		if err != nil || commit.Succeeded {
			return &set.Operation, err
		}
	}
	return nil, arm.ErrContainerBusy
}

func (r *Region) geoAudit(set geoReplicaSet, action string, now time.Time) clientv3.Op {
	return r.auditOp(set.Scope, arm.AuditEvent{Time: now, Actor: set.Operation.Actor, Action: workload.GeoReplicaSetType + "/" + action,
		Target: set.Address.ID(set.Scope), Outcome: set.Operation.Status})
}
