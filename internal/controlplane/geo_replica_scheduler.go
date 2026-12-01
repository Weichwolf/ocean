package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/Weichwolf/ocean/internal/arm"
	"github.com/Weichwolf/ocean/internal/federation"
	"github.com/Weichwolf/ocean/internal/workload"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func (r *Region) reconcileGeoReplicaSets(ctx context.Context, logger *slog.Logger) {
	root := r.geoReplicaSetsRoot()
	end, cursor := clientv3.GetPrefixRangeEnd(root), root
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 3*time.Second)
		page, err := r.client.Get(read, cursor, clientv3.WithRange(end), clientv3.WithLimit(16), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
		cancel()
		if err == nil {
			for _, row := range page.Kvs {
				if ctx.Err() != nil {
					return
				}
				work, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := r.reconcileGeoReplicaSet(work, string(row.Key), row.Value, row.ModRevision)
				cancel()
				if err != nil && ctx.Err() == nil {
					logger.Warn("geo replica set will retry", "error", err)
				}
			}
			cursor = root
			if page.More {
				cursor = string(page.Kvs[len(page.Kvs)-1].Key) + "\x00"
			}
		} else if ctx.Err() == nil {
			logger.Warn("read geo replica sets", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Region) geoPeerGuards(ctx context.Context, set geoReplicaSet) ([]clientv3.Cmp, error) {
	guards, err := r.approvedGeoTargets(ctx, set.Spec)
	if err != nil {
		return nil, err
	}
	for _, target := range set.Spec.Properties.Targets {
		prefix := r.root + "/federation/paths/" + target.Farm + "/"
		read, err := r.client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithLimit(2))
		if err != nil {
			return nil, err
		}
		connected := false
		for _, row := range read.Kvs {
			if row.Lease != 0 {
				guards = append(guards, clientv3.Compare(clientv3.ModRevision(string(row.Key)), "=", row.ModRevision))
				connected = true
				break
			}
		}
		if !connected {
			return nil, nil
		}
	}
	return guards, nil
}

type geoObservations struct {
	members  []geoReplicaMember
	cpu      []*federation.PlacementCPU
	guards   []clientv3.Cmp
	allFresh bool
	complete bool
	blocked  bool
}

func (r *Region) observeGeoPlacements(ctx context.Context, set geoReplicaSet) (geoObservations, error) {
	result := geoObservations{allFresh: true, complete: true}
	reads := make([]clientv3.Op, 0, len(set.Slots))
	for _, slot := range set.Slots {
		reads = append(reads, clientv3.OpGet(slot.Observations(r.root), clientv3.WithPrefix(), clientv3.WithLimit(2)))
	}
	snapshot, err := r.client.Txn(ctx).Then(reads...).Commit()
	if err != nil {
		return result, err
	}
	now := time.Now()
	for index, slot := range set.Slots {
		member := geoReplicaMember{ID: slot.ID, Farm: slot.Target, Mode: slot.Intent.Mode, State: "WaitingForPeer"}
		var latest federation.PlacementObservation
		var guard clientv3.Cmp
		for _, row := range snapshot.Responses[index].GetResponseRange().Kvs {
			var observed federation.PlacementObservation
			if row.Lease == 0 || json.Unmarshal(row.Value, &observed) != nil || observed.Generation != slot.Intent.Generation ||
				observed.SeenAt.After(now) || now.Sub(observed.SeenAt) > 12*time.Second {
				continue
			}
			// A second lane may still be waiting to pair on the target.
			if latest.SeenAt.IsZero() || observed.HTTPStatus == http.StatusAccepted && latest.HTTPStatus != http.StatusAccepted ||
				observed.HTTPStatus == latest.HTTPStatus && observed.SeenAt.After(latest.SeenAt) {
				latest = observed
				guard = clientv3.Compare(clientv3.ModRevision(string(row.Key)), "=", row.ModRevision)
			}
		}
		fresh := !latest.SeenAt.IsZero() && latest.HTTPStatus != http.StatusServiceUnavailable
		result.allFresh = result.allFresh && fresh
		if fresh {
			result.guards = append(result.guards, guard)
			member.State = latest.View.State
			if latest.HTTPStatus != http.StatusAccepted || member.State == federation.PlacementBlocked {
				member.State = federation.PlacementBlocked
				result.blocked = true
			}
			if latest.View.Endpoint.IsValid() {
				member.Endpoint = latest.View.Endpoint.String()
			}
		}
		wanted := map[string]string{federation.Active: federation.PlacementReady, federation.Standby: federation.PlacementReserved, federation.Retire: federation.PlacementRetired}
		result.complete = result.complete && member.State == wanted[slot.Intent.Mode]
		result.members = append(result.members, member)
		result.cpu = append(result.cpu, latest.View.CPU)
	}
	return result, nil
}

func (r *Region) reconcileGeoReplicaSet(ctx context.Context, key string, data []byte, revision int64) error {
	set, err := r.decodeGeoReplicaSet(key, data)
	if err != nil {
		return err
	}
	guards := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", revision)}
	if set.Deleting && !set.Sent {
		return r.finishGeoReplicaDelete(ctx, key, guards, set)
	}
	peers, err := r.geoPeerGuards(ctx, set)
	if err != nil {
		return err
	}
	var seen geoObservations
	if set.Sent {
		seen, err = r.observeGeoPlacements(ctx, set)
		if err != nil {
			return err
		}
	}
	if len(peers) == 0 {
		return r.publishGeoReplicaStatus(ctx, key, guards, set, "WaitingForPeer", seen.members, false)
	}
	guards = append(guards, peers...)
	if !set.Sent {
		set.Sent = true
		return r.writeGeoPlacements(ctx, key, guards, set, set.Slots)
	}
	if !seen.allFresh {
		return r.publishGeoReplicaStatus(ctx, key, guards, set, "WaitingForPeer", seen.members, false)
	}
	guards = append(guards, seen.guards...)
	if set.Deleting {
		var updated []federation.OutboundPlacement
		for index := range set.Slots {
			if set.Slots[index].Intent.Mode != federation.Retire {
				set.Slots[index].Intent.Mode = federation.Retire
				set.Slots[index].Intent.Generation++
				updated = append(updated, set.Slots[index])
			}
		}
		if len(updated) != 0 {
			return r.writeGeoPlacements(ctx, key, guards, set, updated)
		}
		if seen.complete {
			return r.finishGeoReplicaDelete(ctx, key, guards, set)
		}
		return r.publishGeoReplicaStatus(ctx, key, guards, set, "Deleting", seen.members, false)
	}
	if !seen.complete {
		state := "Updating"
		if seen.blocked {
			state = federation.PlacementBlocked
		}
		return r.publishGeoReplicaStatus(ctx, key, guards, set, state, seen.members, false)
	}
	if updated := updateGeoMetricWindows(&set); len(updated) != 0 {
		return r.writeGeoPlacements(ctx, key, guards, set, updated)
	}
	// Promote before demoting. A new desired distribution cannot stop any
	// existing replica until every earlier activation has been observed.
	for _, mode := range []string{federation.Active, federation.Standby} {
		if updated := selectGeoPlacements(&set, mode); len(updated) != 0 {
			return r.writeGeoPlacements(ctx, key, guards, set, updated)
		}
	}
	if set.Spec.Properties.CPU != nil && set.Operation.Status == arm.OperationSucceeded {
		scaled, err := r.autoscaleGeoReplicaSet(ctx, key, guards, set, seen.cpu)
		if err != nil || scaled {
			return err
		}
	}
	return r.publishGeoReplicaStatus(ctx, key, guards, set, arm.OperationSucceeded, seen.members, true)
}

func updateGeoMetricWindows(set *geoReplicaSet) []federation.OutboundPlacement {
	var updates []federation.OutboundPlacement
	for index := range set.Slots {
		slot := &set.Slots[index]
		if window := set.cpuWindow(); slot.Intent.CPUWindow != window {
			slot.Intent.CPUWindow = window
			slot.Intent.Generation++
			updates = append(updates, *slot)
		}
	}
	return updates
}

func selectGeoPlacements(set *geoReplicaSet, phase string) []federation.OutboundPlacement {
	var updates []federation.OutboundPlacement
	index := 0
	desired := set.desiredByTarget()
	for farm, target := range set.Spec.Properties.Targets {
		for local := range target.Replicas + target.Standby {
			slot := &set.Slots[index]
			index++
			wanted := federation.Standby
			if local < desired[farm] {
				wanted = federation.Active
			}
			if wanted == phase && slot.Intent.Mode != wanted {
				slot.Intent.Mode = wanted
				slot.Intent.Generation++
				updates = append(updates, *slot)
			}
		}
	}
	return updates
}

func (r *Region) writeGeoPlacements(ctx context.Context, key string, guards []clientv3.Cmp, set geoReplicaSet, placements []federation.OutboundPlacement, events ...clientv3.Op) error {
	writes := append([]clientv3.Op{putJSON(key, set)}, events...)
	for _, slot := range placements {
		writes = append(writes, putJSON(slot.Key(r.root), slot))
	}
	_, err := r.client.Txn(ctx).If(guards...).Then(writes...).Commit()
	return err
}

func (r *Region) autoscaleGeoReplicaSet(ctx context.Context, key string, guards []clientv3.Cmp, set geoReplicaSet,
	samples []*federation.PlacementCPU) (bool, error) {
	policy := set.Spec.Properties.CPU
	now := time.Now().UTC()
	if now.Sub(set.LastScale) < time.Duration(policy.CooldownSeconds)*time.Second {
		return false, nil
	}
	var load float64
	var count int
	for index, slot := range set.Slots {
		if slot.Intent.Mode != federation.Active {
			continue
		}
		sample := samples[index]
		if !sample.Fresh(now, policy.WindowSeconds) || sample.First.Before(set.LastScale) {
			return false, nil
		}
		load += sample.Percent
		count++
	}
	if count == 0 {
		return false, nil
	}
	desired := set.desiredByTarget()
	average := load / float64(count)
	mode, change := federation.Active, 1
	if average < policy.ScaleInBelow {
		mode, change = federation.Standby, -1
	} else if average <= policy.ScaleOutAbove {
		return false, nil
	}
	target := geoScaleTarget(set.Spec.Properties.Targets, desired, change)
	if target < 0 {
		return false, nil
	}
	desired[target] += change
	set.Desired, set.LastScale = desired, now
	updates := selectGeoPlacements(&set, mode)
	event := r.auditOp(set.Scope, arm.AuditEvent{Time: now, Actor: "ocean-geo-autoscaler", Action: workload.GeoReplicaSetType + "/scale",
		Target: set.Address.ID(set.Scope), Outcome: arm.OperationSucceeded})
	return true, r.writeGeoPlacements(ctx, key, guards, set, updates, event)
}

func geoScaleTarget(targets []workload.GeoReplicaTarget, desired []int, change int) int {
	selected, excess := -1, 0
	for index, target := range targets {
		count := desired[index]
		if count+change < target.Replicas || count+change > target.ScaleLimit() {
			continue
		}
		additional := count - target.Replicas
		if selected < 0 || change > 0 && additional < excess || change < 0 && additional > excess {
			selected, excess = index, additional
		}
	}
	return selected
}

func (r *Region) finishGeoReplicaDelete(ctx context.Context, key string, guards []clientv3.Cmp, set geoReplicaSet) error {
	now := time.Now().UTC()
	set.Operation.Status, set.Operation.FinishedAt = arm.OperationSucceeded, &now
	writes := []clientv3.Op{clientv3.OpDelete(key), clientv3.OpDelete(r.inventoryPrefix(set.Scope) + set.Address.Key()),
		putJSON(r.operationKey(set.Scope, set.Operation.ID), set.Operation), r.geoAudit(set, "delete", now)}
	for _, slot := range set.Slots {
		writes = append(writes, clientv3.OpDelete(slot.Key(r.root)), clientv3.OpDelete(slot.Observations(r.root), clientv3.WithPrefix()))
	}
	_, err := r.client.Txn(ctx).If(guards...).Then(writes...).Commit()
	return err
}

func (r *Region) publishGeoReplicaStatus(ctx context.Context, key string, guards []clientv3.Cmp, set geoReplicaSet,
	state string, members []geoReplicaMember, success bool) error {
	inv := r.inventoryPrefix(set.Scope) + set.Address.Key()
	previous, err := r.client.Get(ctx, inv)
	if err != nil {
		return err
	}
	if len(previous.Kvs) != 1 {
		return errors.New("geo replica set inventory is unavailable")
	}
	row := previous.Kvs[0]
	view, err := decodeInventoryResource(row.Value, set.Address.Key())
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	next := geoProjection(set, state, members, now)
	var writes []clientv3.Op
	if success && set.Operation.Status == arm.OperationInProgress {
		set.Operation.Status, set.Operation.FinishedAt = arm.OperationSucceeded, &now
		writes = append(writes, putJSON(key, set), putJSON(r.operationKey(set.Scope, set.Operation.ID), set.Operation), r.geoAudit(set, "write", now))
	}
	if state != view.ProvisioningState || !bytes.Equal(view.Properties, next.Properties) {
		writes = append(writes, putJSON(inv, next))
	}
	if len(writes) == 0 {
		return nil
	}
	guards = append(guards, clientv3.Compare(clientv3.ModRevision(inv), "=", row.ModRevision))
	_, err = r.client.Txn(ctx).If(guards...).Then(writes...).Commit()
	return err
}
