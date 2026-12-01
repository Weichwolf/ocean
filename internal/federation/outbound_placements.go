package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	clientv3 "go.etcd.io/etcd/client/v3"
)

type OutboundPlacement struct {
	ID     string          `json:"id"`
	Target string          `json:"target"`
	Intent PlacementIntent `json:"intent"`
}

type PlacementObservation struct {
	Generation int64         `json:"generation"`
	HTTPStatus int           `json:"httpStatus"`
	View       PlacementView `json:"view"`
	SeenAt     time.Time     `json:"seenAt"`
}

func OutboundPlacementPrefix(region string) string {
	return region + "/federation/outbound-placements/"
}

func (p OutboundPlacement) Key(region string) string {
	return OutboundPlacementPrefix(region) + p.Target + "/" + p.ID
}

func (p OutboundPlacement) Observations(region string) string {
	return region + "/federation/outbound-observations/" + p.Target + "/" + p.ID + "/"
}

func (p OutboundPlacement) valid(region, key string) bool {
	return p.Key(region) == key && placementID.MatchString(p.ID) && label.MatchString(p.Target) &&
		label.MatchString(p.Intent.Grant) && label.MatchString(p.Intent.Tenant) && label.MatchString(p.Intent.Subscription) &&
		p.Intent.Generation > 0 && ValidPlacementCPUWindow(p.Intent.CPUWindow) && slices.Contains([]string{Standby, Active, Retire}, p.Intent.Mode)
}

func (s *Service) reconcileOutboundPlacements(ctx context.Context, logger *slog.Logger) {
	prefix := OutboundPlacementPrefix(s.region)
	end, cursor := clientv3.GetPrefixRangeEnd(prefix), prefix
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 3*time.Second)
		page, err := s.client.Get(read, cursor, clientv3.WithRange(end), clientv3.WithLimit(16), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
		cancel()
		if err == nil {
			var pending sync.WaitGroup
			for _, item := range page.Kvs {
				pending.Go(func() {
					var placement OutboundPlacement
					key := string(item.Key)
					if json.Unmarshal(item.Value, &placement) != nil || !placement.valid(s.region, key) {
						logger.Warn("invalid outbound placement", "key", key)
						return
					}
					if err := s.dispatchPlacement(ctx, placement, item.ModRevision); err != nil && ctx.Err() == nil {
						logger.Debug("outbound placement will retry", "target", placement.Target, "error", err)
					}
				})
			}
			pending.Wait()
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

func (s *Service) dispatchPlacement(parent context.Context, outbound OutboundPlacement, revision int64) error {
	peer, paired := s.cfg.Policy.Peers[outbound.Target]
	if !paired {
		return errors.New("placement target is outside the approved farm policy")
	}
	ctx, cancel := context.WithTimeout(parent, 7*time.Second)
	defer cancel()
	key := outbound.Key(s.region)
	path := s.root + "/paths/" + outbound.Target + "/" + s.cfg.Path
	guards := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(key), "=", revision),
		clientv3.Compare(clientv3.Value(s.root+"/policy"), "=", s.policy),
		clientv3.Compare(clientv3.Version(s.root+"/pairs/"+outbound.Target), ">", 0),
		clientv3.Compare(clientv3.LeaseValue(path), "!=", 0)}
	read, err := s.client.Txn(ctx).If(guards...).Then(clientv3.OpGet(path)).Commit()
	if err != nil || !read.Succeeded {
		return err
	}
	lanes := read.Responses[0].GetResponseRange().Kvs
	if len(lanes) != 1 || lanes[0].Lease == 0 {
		return nil
	}
	body, err := json.Marshal(outbound.Intent)
	if err != nil {
		return err
	}
	url := "https://" + net.JoinHostPort(peer.DNSName, strconv.Itoa(int(peer.Paths[s.cfg.Path].Port()))) +
		"/ocean/federation/v1/placements/" + s.cfg.Policy.Farm + "/" + outbound.ID
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := s.remotes[outbound.Target].Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	observation := PlacementObservation{Generation: outbound.Intent.Generation, HTTPStatus: response.StatusCode, SeenAt: time.Now().UTC()}
	if response.StatusCode == http.StatusAccepted {
		observation.View, err = config.Decode(http.MaxBytesReader(nil, response.Body, 4096), PlacementView{})
		if err != nil || !validPlacementReply(peer, outbound.Intent, observation.View) {
			return errors.New("invalid placement reply from peer")
		}
		if !observation.View.CPU.Fresh(observation.SeenAt, outbound.Intent.CPUWindow) {
			observation.View.CPU = nil
		}
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	guards = append(guards, clientv3.Compare(clientv3.ModRevision(path), "=", lanes[0].ModRevision))
	_, err = s.client.Txn(ctx).If(guards...).Then(clientv3.OpPut(outbound.Observations(s.region)+s.cfg.Path, string(encoded),
		clientv3.WithLease(clientv3.LeaseID(lanes[0].Lease)))).Commit()
	return err
}

func validPlacementReply(peer Peer, intent PlacementIntent, view PlacementView) bool {
	if view.Generation != intent.Generation || view.Mode != intent.Mode || view.CPU != nil && (view.State != PlacementReady || intent.CPUWindow == 0) {
		return false
	}
	switch view.State {
	case PlacementReady:
		return intent.Mode == Active && view.Endpoint.Port() != 0 && slices.ContainsFunc(peer.Imports, func(prefix netip.Prefix) bool {
			return prefix.Contains(view.Endpoint.Addr())
		})
	case PlacementReserved:
		return intent.Mode == Standby && !view.Endpoint.IsValid()
	case PlacementRetired:
		return intent.Mode == Retire && !view.Endpoint.IsValid()
	case PlacementPending, PlacementBlocked:
		return !view.Endpoint.IsValid()
	default:
		return false
	}
}
