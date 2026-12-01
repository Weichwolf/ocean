package lab

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/Weichwolf/ocean/internal/qemu"
	"github.com/Weichwolf/ocean/internal/storage"
)

type PowerInterlock struct {
	ID           string    `json:"id"`
	PoweredOffAt time.Time `json:"poweredOffAt"`
}

// Interlock persists a power-on guard before powering off the verified guest.
// The guard remains armed if the outcome of power-off is unknown.
func (lab *Lab) Interlock(ctx context.Context, guest, id string) (PowerInterlock, error) {
	lock, err := lab.lock()
	if err != nil {
		return PowerInterlock{}, err
	}
	defer func() { _ = lock.Close() }()
	current, index, err := lab.interlockState(guest, id)
	if err != nil {
		return PowerInterlock{}, err
	}
	machine := &current.Machines[index]
	if machine.Interlock == nil {
		machine.Interlock = &PowerInterlock{ID: id}
		if err := lab.save(current); err != nil {
			return PowerInterlock{}, err
		}
	}
	running, err := lab.running(guest)
	if err != nil {
		return PowerInterlock{}, err
	}
	if running {
		if err := qemu.PowerOffAndWait(ctx, filepath.Join(lab.node(guest), "qmp"), "ocean-"+guest); err != nil {
			return PowerInterlock{}, err
		}
	} else if machine.Interlock.PoweredOffAt.IsZero() {
		return PowerInterlock{}, errors.New("no terminal process observation for the interlocked guest")
	}
	machine.Interlock.PoweredOffAt = time.Now().UTC()
	return *machine.Interlock, lab.save(current)
}

// ReleaseInterlock permits an explicit lab reset after retiring the old writer.
func (lab *Lab) ReleaseInterlock(guest, id string) error {
	lock, err := lab.lock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	current, index, err := lab.interlockState(guest, id)
	if err != nil {
		return err
	}
	if current.Machines[index].Interlock == nil {
		return nil
	}
	current.Machines[index].Interlock = nil
	return lab.save(current)
}

func (lab *Lab) interlockState(guest, id string) (state, int, error) {
	if !storage.ValidID(id) {
		return state{}, -1, errors.New("an explicit power interlock ID is required")
	}
	current, err := lab.load()
	if err != nil {
		return state{}, -1, err
	}
	index := slices.IndexFunc(current.Machines, func(machine Machine) bool { return machine.Guest.Name == guest })
	if index < 0 {
		return state{}, -1, fmt.Errorf("unknown guest %q", guest)
	}
	if hold := current.Machines[index].Interlock; hold != nil && hold.ID != id {
		return state{}, -1, fmt.Errorf("guest %q has a different power interlock", guest)
	}
	return current, index, nil
}
