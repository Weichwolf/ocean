package georecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Weichwolf/ocean/internal/storage"
	"golang.org/x/sys/unix"
)

type ActivationRequest struct {
	Volume Volume `json:"volume"`
	Epoch  int64  `json:"writerEpoch"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
}

func (r ActivationRequest) valid() bool {
	return r.Volume.valid() && r.Epoch > 1 && r.UID > 0 && r.GID > 0
}

type ActiveVolume struct {
	Image string `json:"imageId"`
	Path  string `json:"mountPath"`
	Epoch int64  `json:"writerEpoch"`
}

// Activate supplies an exclusive writable mount only to the exact committed
// assignment. It clones from the verified immutable data and preserves that
// snapshot for retries and forensic verification.
func (w ReplicaWorker) Activate(ctx context.Context, request ActivationRequest, key []byte) (ActiveVolume, error) {
	if !request.valid() || !w.Writer.valid() || len(key) != storage.KeySize {
		return ActiveVolume{}, ErrInvalid
	}
	if w.Authority.identity.host == "" || !w.matchesCertificate() {
		return ActiveVolume{}, ErrTarget
	}
	before, err := w.Authority.state(ctx, request.Volume)
	if err != nil {
		return ActiveVolume{}, err
	}
	if before.Writer != w.Writer || before.Epoch != request.Epoch {
		return ActiveVolume{}, ErrConflict
	}
	point := before.Checkpoint
	if point == nil || point.Volume != request.Volume || point.Epoch != request.Epoch-1 || point.Replacement != w.Writer ||
		!storage.ValidID(point.Image) || !storage.ValidID(point.Snapshot) || !validDigest(point.SHA256) || !validReplicaSize(point.Bytes) {
		return ActiveVolume{}, ErrProof
	}
	child := writerImage(before)
	lock, err := w.writerLock(child)
	if err != nil {
		return ActiveVolume{}, err
	}
	defer func() { _ = lock.Close() }()
	if err := w.verifyImage(ctx, point.Image, *point); err != nil {
		return ActiveVolume{}, err
	}
	if err := w.Storage.CloneReplica(ctx, point.Image, point.Snapshot, child); err != nil {
		return ActiveVolume{}, err
	}
	after, err := w.Authority.state(ctx, request.Volume)
	if err != nil {
		return ActiveVolume{}, err
	}
	if after.Writer != before.Writer || after.Epoch != before.Epoch || after.Checkpoint == nil || *after.Checkpoint != *point {
		return ActiveVolume{}, ErrConflict
	}
	path, err := w.Storage.Mount(ctx, child, key, request.UID, request.GID)
	if err != nil {
		return ActiveVolume{}, err
	}
	return ActiveVolume{Image: child, Path: path, Epoch: after.Epoch}, nil
}

// Deactivate withdraws a local writer mount even when quorum is unavailable.
// The writable child remains for a later authorized reactivation.
func (w ReplicaWorker) Deactivate(ctx context.Context, request ActivationRequest) error {
	if !request.valid() || !w.Writer.valid() {
		return ErrInvalid
	}
	child := writerImage(State{Volume: request.Volume, Writer: w.Writer, Epoch: request.Epoch})
	lock, err := w.writerLock(child)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	return w.Storage.Unmount(ctx, child)
}

func writerImage(state State) string {
	digest := sha256.Sum256(fmt.Appendf(nil, "%s/%s/%s/%s/%s/%d", state.Volume.key(), state.Writer.Farm,
		state.Writer.Host, state.Writer.Placement, state.Writer.Generation, state.Epoch))
	return "geo-writer-" + hex.EncodeToString(digest[:24])
}

func (w ReplicaWorker) writerLock(child string) (*os.File, error) {
	path := w.Storage.MountPath(child)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("lock replica writer: %w", err), file.Close())
	}
	return file, nil
}
