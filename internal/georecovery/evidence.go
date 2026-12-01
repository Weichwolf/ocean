// Package georecovery coordinates single-writer ownership across farms.
package georecovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/storage"
)

var (
	ErrInvalid = errors.New("invalid geo volume or writer")
	ErrProof   = errors.New("invalid fencing or checkpoint evidence")
	ErrTarget  = errors.New("the replacement farm is not authorized")
)

type Volume struct {
	Tenant       string `json:"tenantId"`
	Subscription string `json:"subscriptionId"`
	ID           string `json:"volumeId"`
}

func (v Volume) valid() bool {
	return storage.ValidID(v.Tenant) && storage.ValidID(v.Subscription) && storage.ValidID(v.ID)
}

type Writer struct {
	Farm       string `json:"farm"`
	Host       string `json:"hostId"`
	Placement  string `json:"placementId"`
	Generation string `json:"generation"`
}

func (w Writer) valid() bool {
	return storage.ValidID(w.Farm) && storage.ValidID(w.Host) && storage.ValidID(w.Placement) && storage.ValidID(w.Generation)
}

type FarmTrust struct {
	FenceKey      []byte `json:"fencePublicKey"`
	CheckpointKey []byte `json:"checkpointPublicKey"`
}

// Enrollment fixes the tenant's eligible farms and their evidence authorities.
type Enrollment struct {
	InitialWriter   Writer               `json:"initialWriter"`
	MaxDataLossSecs int                  `json:"maxDataLossSeconds"`
	Farms           map[string]FarmTrust `json:"farms"`
}

func (e Enrollment) valid() bool {
	if !e.InitialWriter.valid() || e.MaxDataLossSecs < 1 || e.MaxDataLossSecs > 86400 || len(e.Farms) < 2 || len(e.Farms) > 16 {
		return false
	}
	if _, ok := e.Farms[e.InitialWriter.Farm]; !ok {
		return false
	}
	keys := make(map[string]bool, 2*len(e.Farms))
	for farm, trust := range e.Farms {
		if !storage.ValidID(farm) {
			return false
		}
		for _, key := range [][]byte{trust.FenceKey, trust.CheckpointKey} {
			if len(key) != ed25519.PublicKeySize || keys[string(key)] {
				return false
			}
			keys[string(key)] = true
		}
	}
	return true
}

// Checkpoint identifies an encrypted recovery image confirmed by both farms.
// The target must verify that Image and Snapshot refer to its staged copy
// before signing, and preserve it until the transfer is resolved.
type Checkpoint struct {
	Volume      Volume    `json:"volume"`
	Epoch       int64     `json:"writerEpoch"`
	Source      Writer    `json:"source"`
	Replacement Writer    `json:"replacement"`
	Image       string    `json:"imageId"`
	Snapshot    string    `json:"snapshotId"`
	SHA256      string    `json:"encryptedSHA256"`
	Bytes       int64     `json:"encryptedBytes,omitempty"`
	CapturedAt  time.Time `json:"capturedAt"`
}

type SignedCheckpoint struct {
	Attestation     []byte `json:"attestation"`
	SourceSignature []byte `json:"sourceSignature"`
	TargetSignature []byte `json:"targetSignature"`
}

// WriterFence attests that the writer is powered off and a persistent
// interlock keeps its generation from resuming. Expiry limits when a proof
// can be submitted and does not release the interlock.
type WriterFence struct {
	Volume     Volume    `json:"volume"`
	Epoch      int64     `json:"writerEpoch"`
	Writer     Writer    `json:"writer"`
	Interlock  string    `json:"interlockId"`
	ObservedAt time.Time `json:"observedAt"`
}

type Transfer struct {
	Epoch       int64               `json:"writerEpoch"`
	Replacement Writer              `json:"replacement"`
	Fence       storage.SignedFence `json:"fence"`
	Checkpoint  SignedCheckpoint    `json:"checkpoint"`
}

func verifyTransfer(current record, request Transfer, now time.Time) (Checkpoint, error) {
	previous, next := current.State.Writer, request.Replacement
	source := current.Policy.Farms[previous.Farm]
	target, allowed := current.Policy.Farms[next.Farm]
	if !allowed || previous.Farm == next.Farm {
		return Checkpoint{}, ErrTarget
	}
	if !next.valid() || previous.Generation == next.Generation || previous.Placement == next.Placement {
		return Checkpoint{}, ErrInvalid
	}
	proof, err := verifyFence(current.State, source.FenceKey, request.Fence, now)
	if err != nil {
		return Checkpoint{}, err
	}
	signed := request.Checkpoint
	if len(signed.Attestation) > 4096 || !ed25519.Verify(source.CheckpointKey, signed.Attestation, signed.SourceSignature) ||
		!ed25519.Verify(target.CheckpointKey, signed.Attestation, signed.TargetSignature) {
		return Checkpoint{}, ErrProof
	}
	point, err := config.Decode(bytes.NewReader(signed.Attestation), Checkpoint{})
	maxDataLoss := time.Duration(current.Policy.MaxDataLossSecs) * time.Second
	if err != nil || point.Volume != current.State.Volume || point.Epoch != current.State.Epoch || point.Source != previous || point.Replacement != next ||
		!storage.ValidID(point.Image) || !storage.ValidID(point.Snapshot) || !validDigest(point.SHA256) || point.CapturedAt.IsZero() ||
		(point.Bytes != 0 && !validReplicaSize(point.Bytes)) ||
		point.CapturedAt.After(proof.ObservedAt) || proof.ObservedAt.Sub(point.CapturedAt) > maxDataLoss {
		return Checkpoint{}, ErrProof
	}
	return point, nil
}

func verifyFence(state State, key ed25519.PublicKey, signed storage.SignedFence, now time.Time) (WriterFence, error) {
	if len(signed.Attestation) > 2048 || !ed25519.Verify(key, signed.Attestation, signed.Signature) {
		return WriterFence{}, ErrProof
	}
	proof, err := config.Decode(bytes.NewReader(signed.Attestation), WriterFence{})
	if err != nil || proof.Volume != state.Volume || proof.Epoch != state.Epoch || proof.Writer != state.Writer ||
		!storage.ValidID(proof.Interlock) || proof.ObservedAt.IsZero() || now.Sub(proof.ObservedAt) > 2*time.Minute ||
		proof.ObservedAt.After(now.Add(5*time.Second)) {
		return WriterFence{}, ErrProof
	}
	return proof, nil
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	var decoded [32]byte
	_, err := hex.Decode(decoded[:], []byte(value))
	return err == nil
}
