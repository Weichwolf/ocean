package georecovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/storage"
)

const minReplicaSize, maxReplicaSize = 128 << 20, 32 << 30

var luks2Header = [...]byte{'L', 'U', 'K', 'S', 0xba, 0xbe, 0, 2}

type ReplicaRequest struct {
	Volume      Volume `json:"volume"`
	Replacement Writer `json:"replacement"`
	Image       string `json:"imageId"`
	Snapshot    string `json:"snapshotId"`
}

func (r ReplicaRequest) valid() bool {
	return r.Volume.valid() && r.Replacement.valid() && storage.ValidID(r.Image) && r.Image != r.Volume.ID && storage.ValidID(r.Snapshot)
}

type ReplicaWorker struct {
	Writer    Writer
	Storage   storage.Backend
	Authority AuthorityClient
	Key       ed25519.PrivateKey
}

// Capture exports an already-flushed volume without releasing its writer.
// Each request supplies a fresh snapshot name to preserve capture time.
func (w ReplicaWorker) Capture(ctx context.Context, request ReplicaRequest, destination *os.File) (_ SignedCheckpoint, err error) {
	if !request.valid() || request.Replacement.Farm == w.Writer.Farm || !w.matchesCertificate() || len(w.Key) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, ErrInvalid
	}
	trust, err := w.Authority.replication(ctx, request.Volume, request.Replacement.Farm)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	if trust.State.Writer != w.Writer || !ed25519.PublicKey(trust.SourceKey).Equal(w.Key.Public()) {
		return SignedCheckpoint{}, ErrTarget
	}
	image := trust.State.Volume.ID
	if trust.State.Checkpoint != nil {
		image = trust.State.Checkpoint.Image
		if trust.State.Checkpoint.Bytes != 0 {
			image = writerImage(trust.State)
		}
	}
	if request.Image == image {
		return SignedCheckpoint{}, ErrInvalid
	}
	captured := time.Now().UTC()
	if err := w.Storage.Snapshot(ctx, image, request.Snapshot); err != nil {
		return SignedCheckpoint{}, err
	}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			err = errors.Join(err, w.Storage.RemoveReplicaSnapshot(cleanup, image, request.Snapshot))
		}
	}()
	data := newReplicaDigest()
	if err := w.Storage.ExportReplica(ctx, image, request.Snapshot, io.MultiWriter(data, destination)); err != nil {
		return SignedCheckpoint{}, err
	}
	if !data.valid() {
		return SignedCheckpoint{}, ErrProof
	}
	if err := destination.Sync(); err != nil {
		return SignedCheckpoint{}, err
	}
	point := Checkpoint{Volume: request.Volume, Epoch: trust.State.Epoch, Source: w.Writer, Replacement: request.Replacement,
		Image: request.Image, Snapshot: request.Snapshot, SHA256: data.sum(), Bytes: data.size, CapturedAt: captured}
	if err := w.checkReplication(ctx, point, trust); err != nil {
		return SignedCheckpoint{}, err
	}
	attestation, err := json.Marshal(point)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	return SignedCheckpoint{Attestation: attestation, SourceSignature: ed25519.Sign(w.Key, attestation)}, nil
}

// Stage verifies incoming bytes before publishing a new target image and
// verifies the immutable target snapshot before signing a transfer receipt.
func (w ReplicaWorker) Stage(ctx context.Context, signed SignedCheckpoint, source *os.File) (SignedCheckpoint, error) {
	if len(signed.Attestation) > 4096 || len(signed.TargetSignature) != 0 || !w.matchesCertificate() || len(w.Key) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, ErrInvalid
	}
	point, err := config.Decode(bytes.NewReader(signed.Attestation), Checkpoint{})
	request := ReplicaRequest{Volume: point.Volume, Replacement: point.Replacement, Image: point.Image, Snapshot: point.Snapshot}
	if err != nil || !request.valid() || point.Replacement != w.Writer || !point.Source.valid() || point.CapturedAt.IsZero() ||
		!validDigest(point.SHA256) || !validReplicaSize(point.Bytes) {
		return SignedCheckpoint{}, ErrProof
	}
	trust, err := w.Authority.replication(ctx, point.Volume, w.Writer.Farm)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	if trust.State.Writer != point.Source || trust.State.Epoch != point.Epoch || !ed25519.PublicKey(trust.TargetKey).Equal(w.Key.Public()) ||
		!ed25519.Verify(trust.SourceKey, signed.Attestation, signed.SourceSignature) {
		return SignedCheckpoint{}, ErrProof
	}
	digest := newReplicaDigest()
	if size, err := io.Copy(digest, io.LimitReader(source, point.Bytes+1)); err != nil || size != point.Bytes || !digest.matches(point) {
		return SignedCheckpoint{}, errors.Join(ErrProof, err)
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return SignedCheckpoint{}, err
	}
	if err := w.stageImage(ctx, point, io.LimitReader(source, point.Bytes)); err != nil {
		return SignedCheckpoint{}, err
	}
	if err := w.checkReplication(ctx, point, trust); err != nil {
		return SignedCheckpoint{}, err
	}
	signed.TargetSignature = ed25519.Sign(w.Key, signed.Attestation)
	return signed, nil
}

func (w ReplicaWorker) matchesCertificate() bool {
	identity := w.Authority.identity
	return identity.farm == w.Writer.Farm && (identity.host == "" || identity.host == w.Writer.Host)
}

func (w ReplicaWorker) checkReplication(ctx context.Context, point Checkpoint, before replicationTrust) error {
	trust, err := w.Authority.replication(ctx, point.Volume, point.Replacement.Farm)
	if err != nil {
		return err
	}
	if trust.State.Writer != point.Source || trust.State.Epoch != point.Epoch ||
		!bytes.Equal(trust.SourceKey, before.SourceKey) || !bytes.Equal(trust.TargetKey, before.TargetKey) {
		return ErrConflict
	}
	return nil
}

func (w ReplicaWorker) stageImage(ctx context.Context, point Checkpoint, source io.Reader) (err error) {
	exists, err := w.Storage.ReplicaImageExists(ctx, point.Image)
	if err != nil {
		return err
	}
	if exists {
		return w.verifyImage(ctx, point.Image, point)
	}
	temporary := "geo-stage-" + strings.ToLower(rand.Text())
	snapshot := false
	defer func() {
		if temporary == "" {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if snapshot {
			err = errors.Join(err, w.Storage.RemoveReplicaSnapshot(cleanup, temporary, point.Snapshot))
		}
		err = errors.Join(err, w.Storage.Remove(cleanup, temporary))
	}()
	if err := w.Storage.ImportReplica(ctx, temporary, source); err != nil {
		return err
	}
	if err := w.Storage.Snapshot(ctx, temporary, point.Snapshot); err != nil {
		return err
	}
	snapshot = true
	if err := w.verifyImage(ctx, temporary, point); err != nil {
		return err
	}
	if err := w.Storage.PublishReplica(ctx, temporary, point.Image); err != nil {
		// A concurrent retry may have published the same verified snapshot.
		if verifyErr := w.verifyImage(ctx, point.Image, point); verifyErr != nil {
			return errors.Join(err, verifyErr)
		}
		return nil
	}
	temporary = ""
	return nil
}

func (w ReplicaWorker) verifyImage(ctx context.Context, image string, point Checkpoint) error {
	digest := newReplicaDigest()
	if err := w.Storage.ExportReplica(ctx, image, point.Snapshot, digest); err != nil {
		return err
	}
	if !digest.matches(point) {
		return ErrProof
	}
	return nil
}

type replicaDigest struct {
	sha   hash.Hash
	first [len(luks2Header)]byte
	size  int64
}

func newReplicaDigest() *replicaDigest { return &replicaDigest{sha: sha256.New()} }

func (d *replicaDigest) Write(value []byte) (int, error) {
	if int64(len(value)) > maxReplicaSize-d.size {
		return 0, ErrInvalid
	}
	if d.size < int64(len(d.first)) {
		copy(d.first[d.size:], value)
	}
	d.size += int64(len(value))
	return d.sha.Write(value)
}

func (d *replicaDigest) sum() string { return hex.EncodeToString(d.sha.Sum(nil)) }

func (d *replicaDigest) valid() bool {
	return validReplicaSize(d.size) && d.first == luks2Header
}

func (d *replicaDigest) matches(point Checkpoint) bool {
	return d.valid() && d.size == point.Bytes && d.sum() == point.SHA256
}

func validReplicaSize(size int64) bool {
	return size >= minReplicaSize && size <= maxReplicaSize && size%(1<<20) == 0
}
