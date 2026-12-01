package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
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
