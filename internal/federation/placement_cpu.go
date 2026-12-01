package federation

import (
	"math"
	"time"
)

// PlacementCPU summarizes recent cgroup samples for an observed allocation.
type PlacementCPU struct {
	Percent float64   `json:"percent"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Samples int       `json:"samples"`
}

func (cpu *PlacementCPU) Fresh(now time.Time, window int) bool {
	if cpu == nil || !ValidPlacementCPUWindow(window) || window == 0 || cpu.Samples < 2 || cpu.Samples > 512 ||
		math.IsNaN(cpu.Percent) || cpu.Percent < 0 || cpu.Percent > 100 || cpu.First.IsZero() ||
		cpu.Last.After(now.Add(2*time.Second)) || now.Sub(cpu.Last) > 6*time.Second {
		return false
	}
	covered := cpu.Last.Sub(cpu.First)
	return covered >= time.Duration(window-4)*time.Second && covered <= time.Duration(window)*time.Second
}
