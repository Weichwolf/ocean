package georecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

var (
	ErrUnknown     = errors.New("the geo volume is not enrolled")
	ErrConflict    = errors.New("the geo writer epoch or enrollment has changed")
	errUnavailable = errors.New("geo writer authority state is unavailable")
)

const volumePrefix = "/ocean/v1/geo-recovery/volumes/"

// Authority commits the writer and its evidence in an independent quorum.
// No authority is inferred from timeouts or from a farm's local state.
type Authority struct{ client *clientv3.Client }

func NewAuthority(client *clientv3.Client) Authority { return Authority{client: client} }

type State struct {
	Volume     Volume      `json:"volume"`
	Epoch      int64       `json:"writerEpoch"`
	Writer     Writer      `json:"writer"`
	Checkpoint *Checkpoint `json:"checkpoint,omitempty"`
	ChangedAt  time.Time   `json:"changedAt"`
}

type record struct {
	Policy       Enrollment `json:"policy"`
	State        State      `json:"state"`
	LastTransfer string     `json:"lastTransfer,omitempty"`
}

func (v Volume) key() string { return volumePrefix + v.Tenant + "/" + v.Subscription + "/" + v.ID }

func (a Authority) Ready(ctx context.Context) error {
	_, err := a.client.Get(ctx, volumePrefix, clientv3.WithLimit(1), clientv3.WithKeysOnly())
	return err
}

func (a Authority) Enroll(ctx context.Context, volume Volume, enrollment Enrollment) (State, error) {
	if !volume.valid() || !enrollment.valid() {
		return State{}, ErrInvalid
	}
	state := State{Volume: volume, Epoch: 1, Writer: enrollment.InitialWriter, ChangedAt: time.Now().UTC()}
	current := record{State: state, Policy: enrollment}
	key := volume.key()
	encoded, err := json.Marshal(current)
	if err != nil {
		return State{}, err
	}
	result, err := a.client.Txn(ctx).If(clientv3.Compare(clientv3.Version(key), "=", 0)).
		Then(clientv3.OpPut(key, string(encoded))).Else(clientv3.OpGet(key)).Commit()
	if err != nil {
		return State{}, err
	}
	if result.Succeeded {
		return state, nil
	}
	rows := result.Responses[0].GetResponseRange().Kvs
	if len(rows) != 1 || json.Unmarshal(rows[0].Value, &current) != nil || !current.valid(volume) {
		return State{}, errUnavailable
	}
	if !reflect.DeepEqual(current.Policy, enrollment) {
		return State{}, ErrConflict
	}
	return current.State, nil
}

func (a Authority) Read(ctx context.Context, volume Volume, farm string) (State, error) {
	current, _, err := a.read(ctx, volume)
	if err != nil {
		return State{}, err
	}
	if _, approved := current.Policy.Farms[farm]; farm != "" && !approved {
		return State{}, ErrTarget
	}
	return current.State, nil
}

func (a Authority) read(ctx context.Context, volume Volume) (record, int64, error) {
	var current record
	if !volume.valid() {
		return current, 0, ErrInvalid
	}
	result, err := a.client.Get(ctx, volume.key())
	if err != nil {
		return current, 0, err
	}
	if len(result.Kvs) == 0 {
		return current, 0, ErrUnknown
	}
	row := result.Kvs[0]
	if json.Unmarshal(row.Value, &current) != nil || !current.valid(volume) {
		return current, 0, errUnavailable
	}
	return current, row.ModRevision, nil
}

func (r record) valid(volume Volume) bool {
	s := r.State
	if !r.Policy.valid() || s.Volume != volume || s.Epoch < 1 || !s.Writer.valid() || s.ChangedAt.IsZero() {
		return false
	}
	if _, approved := r.Policy.Farms[s.Writer.Farm]; !approved {
		return false
	}
	if s.Epoch == 1 {
		return s.Checkpoint == nil && r.LastTransfer == "" && s.Writer == r.Policy.InitialWriter
	}
	return validDigest(r.LastTransfer) && s.Checkpoint != nil && s.Checkpoint.Volume == volume &&
		s.Checkpoint.Epoch == s.Epoch-1 && s.Checkpoint.Replacement == s.Writer
}

func (a Authority) Transfer(ctx context.Context, volume Volume, request Transfer) (State, error) {
	if request.Epoch < 1 || request.Epoch == math.MaxInt64 || !request.Replacement.valid() ||
		len(request.Fence.Attestation) > 2048 || len(request.Checkpoint.Attestation) > 4096 {
		return State{}, ErrInvalid
	}
	evidence, err := json.Marshal(request)
	if err != nil {
		return State{}, err
	}
	digest := sha256.Sum256(evidence)
	receipt := hex.EncodeToString(digest[:])
	for range 4 {
		current, revision, err := a.read(ctx, volume)
		if err != nil {
			return State{}, err
		}
		if current.State.Epoch == request.Epoch+1 && current.LastTransfer == receipt {
			return current.State, nil
		}
		if current.State.Epoch != request.Epoch {
			return State{}, ErrConflict
		}
		now := time.Now().UTC()
		point, err := verifyTransfer(current, request, now)
		if err != nil {
			return State{}, err
		}
		current.State = State{Volume: volume, Epoch: request.Epoch + 1, Writer: request.Replacement, Checkpoint: &point, ChangedAt: now}
		current.LastTransfer = receipt
		encoded, err := json.Marshal(current)
		if err != nil {
			return State{}, err
		}
		key := volume.key()
		audit := fmt.Sprintf("%s/transfers/%d", key, current.State.Epoch)
		response, err := a.client.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(key), "=", revision),
			clientv3.Compare(clientv3.Version(audit), "=", 0)).Then(clientv3.OpPut(key, string(encoded)),
			clientv3.OpPut(audit, string(evidence))).Commit()
		if err != nil {
			return State{}, err
		}
		if response.Succeeded {
			return current.State, nil
		}
	}
	return State{}, ErrConflict
}
