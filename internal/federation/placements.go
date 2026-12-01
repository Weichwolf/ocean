package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/workload"
	clientv3 "go.etcd.io/etcd/client/v3"
)

const (
	Active  = "Active"
	Standby = "Standby"
	Retire  = "Retire"

	PlacementPending  = "Pending"
	PlacementReady    = "Ready"
	PlacementReserved = "Reserved"
	PlacementRetired  = "Retired"
	PlacementBlocked  = "Blocked"
)

var placementID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// PlacementGrant binds one home subscription to one explicitly approved local
// scope, private subnet, replica limit and immutable stateless template.
type PlacementGrant struct {
	Home               string                       `json:"home"`
	HomeTenant         string                       `json:"homeTenant"`
	HomeSubscription   string                       `json:"homeSubscription"`
	TargetTenant       string                       `json:"targetTenant"`
	TargetSubscription string                       `json:"targetSubscription"`
	ResourceGroup      string                       `json:"resourceGroup"`
	Subnet             string                       `json:"subnetId"`
	Prefix             netip.Prefix                 `json:"prefix"`
	Limit              int                          `json:"limit"`
	Container          workload.ContainerProperties `json:"container"`
}

func (grant PlacementGrant) Group(location, name string) workload.ContainerGroup {
	return (workload.ReplicaSetSpec{Location: location, Properties: workload.ReplicaSetProperties{
		SubnetID: grant.Subnet, Container: grant.Container,
	}}).ContainerGroup(name)
}

func validatePlacementGrants(cfg Config) error {
	if len(cfg.PlacementGrants) > 32 {
		return errors.New("too many federation placement grants")
	}
	for name, grant := range cfg.PlacementGrants {
		_, paired := cfg.Policy.Peers[grant.Home]
		group := grant.Group(cfg.Policy.Farm, "ocean-geo")
		if !paired || !label.MatchString(name) || !label.MatchString(grant.HomeTenant) ||
			!label.MatchString(grant.HomeSubscription) || !label.MatchString(grant.TargetTenant) ||
			!label.MatchString(grant.TargetSubscription) || grant.ResourceGroup == "" || grant.Subnet == "" ||
			grant.Limit < 1 || grant.Limit > 16 || grant.Prefix != grant.Prefix.Masked() ||
			len(grant.Container.Ports) != 1 || len(grant.Container.VolumeMounts) != 0 ||
			len(grant.Container.EnvironmentVariables) != 0 ||
			group.Validate("ocean-geo") != nil ||
			!slices.ContainsFunc(cfg.Policy.Exports, func(export netip.Prefix) bool {
				return export.Bits() <= grant.Prefix.Bits() && export.Contains(grant.Prefix.Addr())
			}) {
			return fmt.Errorf("invalid stateless federation placement grant %q", name)
		}
	}
	return nil
}

type PlacementIntent struct {
	Grant        string `json:"grant"`
	Tenant       string `json:"tenant"`
	Subscription string `json:"subscription"`
	Generation   int64  `json:"generation"`
	Mode         string `json:"mode"`
	CPUWindow    int    `json:"cpuWindowSeconds,omitempty"`
}

func ValidPlacementCPUWindow(seconds int) bool { return seconds == 0 || seconds >= 8 && seconds <= 300 }

func (intent PlacementIntent) Matches(grant PlacementGrant, home string) bool {
	return home == grant.Home && intent.Tenant == grant.HomeTenant && intent.Subscription == grant.HomeSubscription
}

type PlacementView struct {
	Generation int64          `json:"generation"`
	Mode       string         `json:"mode"`
	State      string         `json:"state"`
	Endpoint   netip.AddrPort `json:"endpoint,omitzero"`
	CPU        *PlacementCPU  `json:"cpu,omitempty"`
}

type PlacementRecord struct {
	ID        string          `json:"id"`
	Home      string          `json:"home"`
	Intent    PlacementIntent `json:"intent"`
	State     string          `json:"state"`
	Endpoint  netip.AddrPort  `json:"endpoint,omitzero"`
	CPU       *PlacementCPU   `json:"cpu,omitempty"`
	Counted   bool            `json:"counted"`
	ChangedAt time.Time       `json:"changedAt"`
}

func (record PlacementRecord) Valid(root, key string) bool {
	return placementID.MatchString(record.ID) && label.MatchString(record.Home) && label.MatchString(record.Intent.Grant) &&
		key == PlacementsPrefix(root)+record.Home+"/"+record.ID && record.Intent.Generation > 0 &&
		ValidPlacementCPUWindow(record.Intent.CPUWindow) &&
		slices.Contains([]string{Active, Standby, Retire}, record.Intent.Mode) &&
		(record.Counted || record.Intent.Mode == Retire && record.State == PlacementRetired)
}

func (record PlacementRecord) view() PlacementView {
	return PlacementView{Generation: record.Intent.Generation, Mode: record.Intent.Mode, State: record.State, Endpoint: record.Endpoint, CPU: record.CPU}
}

func PlacementGrantsKey(region string) string   { return region + "/federation/placement-grants" }
func PlacementsPrefix(region string) string     { return region + "/federation/placements/" }
func PlacementQueuePrefix(region string) string { return region + "/federation/placement-queue/" }
func PlacementUsageKey(region, grant string) string {
	return region + "/federation/placement-usage/" + grant
}

func (s *Service) bootstrapPlacementGrants(ctx context.Context) error {
	if s.grants == "" {
		return nil
	}
	var configured map[string]PlacementGrant
	if err := json.Unmarshal([]byte(s.grants), &configured); err != nil {
		return err
	}
	key := PlacementGrantsKey(s.region)
	for range 8 {
		current, err := s.client.Get(ctx, key)
		if err != nil {
			return err
		}
		var revision int64
		if len(current.Kvs) == 1 {
			item := current.Kvs[0]
			if string(item.Value) == s.grants {
				return nil
			}
			var installed map[string]PlacementGrant
			if json.Unmarshal(item.Value, &installed) != nil {
				return errors.New("invalid installed federation placement grants")
			}
			for name, grant := range installed {
				if !reflect.DeepEqual(configured[name], grant) {
					return errors.New("installed federation placement grants are immutable")
				}
			}
			revision = item.ModRevision
		}
		result, err := s.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(key), "=", revision),
			clientv3.Compare(clientv3.Value(s.root+"/policy"), "=", s.policy)).Then(clientv3.OpPut(key, s.grants)).Commit()
		if err != nil || result.Succeeded {
			return err
		}
	}
	return errors.New("federation placement catalogue changed concurrently")
}

var (
	errUnpairedPlacement = errors.New("the placement authority has no live pairing on this path")
	errPlacementVersion  = errors.New("the allocation grant or generation conflicts with its durable intent")
	errPlacementLimit    = errors.New("the target farm allocation limit is exhausted")
)

func (s *Service) placementRequest(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	home, id := r.PathValue("farm"), r.PathValue("placement")
	if !s.authorizedPeer(r, home) {
		http.Error(w, "placement authority is not approved", http.StatusForbidden)
		return "", "", false
	}
	if !placementID.MatchString(id) || r.URL.RawQuery != "" {
		http.Error(w, "invalid allocation ID or query", http.StatusBadRequest)
		return "", "", false
	}
	return home, id, true
}

func (s *Service) placementGuards(home string) []clientv3.Cmp {
	path := s.root + "/paths/" + home + "/" + s.cfg.Path
	return []clientv3.Cmp{clientv3.Compare(clientv3.Value(s.root+"/policy"), "=", s.policy),
		clientv3.Compare(clientv3.Value(PlacementGrantsKey(s.region)), "=", s.grants),
		clientv3.Compare(clientv3.Version(s.root+"/pairs/"+home), ">", 0),
		clientv3.Compare(clientv3.Version(path), ">", 0), clientv3.Compare(clientv3.LeaseValue(path), "!=", 0)}
}

func (s *Service) putPlacement(w http.ResponseWriter, r *http.Request) {
	home, id, ok := s.placementRequest(w, r)
	if !ok {
		return
	}
	intent, err := config.Decode(http.MaxBytesReader(w, r.Body, 4096), PlacementIntent{})
	if err != nil || intent.Generation <= 0 || !ValidPlacementCPUWindow(intent.CPUWindow) || !slices.Contains([]string{Active, Standby, Retire}, intent.Mode) {
		http.Error(w, "invalid placement intent", http.StatusBadRequest)
		return
	}
	grant, ok := s.cfg.PlacementGrants[intent.Grant]
	if !ok || !intent.Matches(grant, home) {
		http.Error(w, "placement grant is not approved for this subscription", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	record, err := s.registerPlacement(ctx, home, id, intent, grant)
	switch {
	case errors.Is(err, errPlacementVersion):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, errPlacementLimit):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case err != nil:
		http.Error(w, "placement state is unavailable", http.StatusServiceUnavailable)
	default:
		writePlacement(w, http.StatusAccepted, record)
	}
}

func (s *Service) getPlacement(w http.ResponseWriter, r *http.Request) {
	home, id, ok := s.placementRequest(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	key := PlacementsPrefix(s.region) + home + "/" + id
	result, err := s.client.Txn(ctx).If(s.placementGuards(home)...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || !result.Succeeded {
		http.Error(w, "placement state is unavailable", http.StatusServiceUnavailable)
		return
	}
	rows := result.Responses[0].GetResponseRange().Kvs
	if len(rows) == 0 {
		http.NotFound(w, r)
		return
	}
	var record PlacementRecord
	if json.Unmarshal(rows[0].Value, &record) != nil || !record.Valid(s.region, key) {
		http.Error(w, "placement state is unavailable", http.StatusServiceUnavailable)
		return
	}
	writePlacement(w, http.StatusOK, record)
}

func writePlacement(w http.ResponseWriter, status int, record PlacementRecord) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(record.view())
}

func (s *Service) registerPlacement(ctx context.Context, home, id string, intent PlacementIntent, grant PlacementGrant) (PlacementRecord, error) {
	key := PlacementsPrefix(s.region) + home + "/" + id
	usageKey := PlacementUsageKey(s.region, intent.Grant)
	for range 12 {
		guards := s.placementGuards(home)
		result, err := s.client.Txn(ctx).If(guards...).Then(clientv3.OpGet(key), clientv3.OpGet(usageKey)).Commit()
		if err != nil {
			return PlacementRecord{}, err
		}
		if !result.Succeeded {
			return PlacementRecord{}, errUnpairedPlacement
		}
		record := PlacementRecord{Home: home, ID: id}
		var revision int64
		rows := result.Responses[0].GetResponseRange().Kvs
		if len(rows) == 1 {
			if json.Unmarshal(rows[0].Value, &record) != nil || !record.Valid(s.region, key) {
				return PlacementRecord{}, errors.New("invalid persisted federation allocation")
			}
			if record.Intent == intent {
				return record, nil
			}
			if record.Intent.Grant != intent.Grant || record.Intent.Generation >= intent.Generation || record.Intent.Mode == Retire {
				return PlacementRecord{}, errPlacementVersion
			}
			revision = rows[0].ModRevision
		}
		var operations []clientv3.Op
		if revision == 0 && intent.Mode != Retire {
			var count int
			var usageRevision int64
			if usage := result.Responses[1].GetResponseRange().Kvs; len(usage) == 1 {
				count, err = strconv.Atoi(string(usage[0].Value))
				if err != nil || count < 0 {
					return PlacementRecord{}, errors.New("invalid federation placement quota usage")
				}
				usageRevision = usage[0].ModRevision
			}
			if count >= grant.Limit {
				return PlacementRecord{}, errPlacementLimit
			}
			record.Counted = true
			guards = append(guards, clientv3.Compare(clientv3.ModRevision(usageKey), "=", usageRevision))
			operations = append(operations, clientv3.OpPut(usageKey, strconv.Itoa(count+1)),
				clientv3.OpPut(PlacementQueuePrefix(s.region)+home+"/"+id, ""))
		}
		record.Intent, record.State, record.Endpoint = intent, PlacementPending, netip.AddrPort{}
		record.CPU = nil
		record.ChangedAt = time.Now().UTC()
		if !record.Counted {
			record.State = PlacementRetired
		}
		data, err := json.Marshal(record)
		if err != nil {
			return PlacementRecord{}, err
		}
		guards = append(guards, clientv3.Compare(clientv3.ModRevision(key), "=", revision))
		committed, err := s.client.Txn(ctx).If(guards...).Then(append(operations, clientv3.OpPut(key, string(data)))...).Commit()
		if err != nil || committed.Succeeded {
			return record, err
		}
	}
	return PlacementRecord{}, errors.New("federation placement changed concurrently")
}
