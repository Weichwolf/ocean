package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// ExportReplica reads the logical ciphertext of an immutable RBD snapshot.
// Raw exports exclude Ceph timestamps and cluster-specific image metadata.
func (b Backend) ExportReplica(ctx context.Context, id, snapshot string, destination io.Writer) error {
	if !ValidID(id) || !ValidID(snapshot) {
		return errors.New("invalid replica snapshot")
	}
	cmd := b.rbd(ctx, "export", "--export-format", "1", "--no-progress", b.image(id)+"@"+snapshot, "-")
	cmd.Stdout = destination
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("export replica ciphertext: %w", err)
	}
	return nil
}

func (b Backend) ImportReplica(ctx context.Context, id string, source io.Reader) error {
	if !ValidID(id) {
		return errors.New("invalid replica image")
	}
	cmd := b.rbd(ctx, "import", "--export-format", "1", "--image-feature", "layering,exclusive-lock", "--no-progress", "-", b.image(id))
	cmd.Stdin = source
	return action(cmd, "import replica ciphertext")
}

func (b Backend) ReplicaImageExists(ctx context.Context, id string) (bool, error) {
	if !ValidID(id) {
		return false, errors.New("invalid replica image")
	}
	size, err := b.imageSize(ctx, id)
	return size > 0, err
}

func (b Backend) PublishReplica(ctx context.Context, temporary, id string) error {
	if !ValidID(temporary) || !ValidID(id) || temporary == id {
		return errors.New("invalid replica image publication")
	}
	return action(b.rbd(ctx, "rename", b.image(temporary), b.image(id)), "publish verified replica image")
}

func (b Backend) RemoveReplicaSnapshot(ctx context.Context, id, snapshot string) error {
	if !ValidID(id) || !ValidID(snapshot) {
		return errors.New("invalid replica snapshot")
	}
	return action(b.rbd(ctx, "snap", "rm", b.image(id)+"@"+snapshot), "remove temporary replica snapshot")
}

// CloneReplica creates an exclusive-lock writable child of a verified snapshot.
// A retry preserves the existing child and its post-recovery writes.
func (b Backend) CloneReplica(ctx context.Context, image, snapshot, child string) error {
	if !ValidID(image) || !ValidID(snapshot) || !ValidID(child) || image == child {
		return errors.New("invalid writable replica")
	}
	parent, err := b.replicaImage(ctx, image+"@"+snapshot)
	if err != nil {
		return err
	}
	exists, err := b.ReplicaImageExists(ctx, child)
	if err != nil {
		return err
	}
	var cloneErr error
	if !exists {
		cloneErr = action(b.rbd(ctx, "clone", "--rbd-default-clone-format", "2", "--image-feature", "layering,exclusive-lock",
			b.image(image)+"@"+snapshot, b.image(child)), "clone verified replica snapshot")
	}
	owned, err := b.replicaImage(ctx, child)
	if err != nil {
		return errors.Join(cloneErr, err)
	}
	if owned.Parent.Pool != b.config.Pool || owned.Parent.Namespace != "" || owned.Parent.ID != parent.ID ||
		owned.Parent.Snapshot != snapshot || owned.Parent.Trashed || owned.Parent.Overlap != parent.Size ||
		owned.Size != parent.Size || !slices.Contains(owned.Features, "exclusive-lock") {
		return errors.New("writable replica does not descend from the authorized snapshot")
	}
	return nil
}

type replicaImageInfo struct {
	ID       string   `json:"id"`
	Size     int64    `json:"size"`
	Features []string `json:"features"`
	Parent   struct {
		Pool      string `json:"pool"`
		Namespace string `json:"pool_namespace"`
		ID        string `json:"id"`
		Snapshot  string `json:"snapshot"`
		Trashed   bool   `json:"trash"`
		Overlap   int64  `json:"overlap"`
	} `json:"parent"`
}

func (b Backend) replicaImage(ctx context.Context, spec string) (replicaImageInfo, error) {
	var image replicaImageInfo
	raw, err := output(b.rbd(ctx, "info", b.image(spec), "--format", "json"), "read replica lineage")
	if err != nil {
		return image, err
	}
	if json.Unmarshal(raw, &image) != nil || image.ID == "" || image.Size <= 0 {
		return replicaImageInfo{}, errors.New("invalid replica lineage")
	}
	return image, nil
}
