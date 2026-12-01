package federation

import (
	"math"
	"testing"
	"time"
)

func TestPlacementCPUFresh(t *testing.T) {
	now := time.Unix(100, 0)
	good := PlacementCPU{Percent: 60, First: now.Add(-9 * time.Second), Last: now.Add(-time.Second), Samples: 5}
	stale, short, future, invalid := good, good, good, good
	stale.First, stale.Last = now.Add(-15*time.Second), now.Add(-7*time.Second)
	short.First = now.Add(-5 * time.Second)
	future.First, future.Last = now.Add(-5*time.Second), now.Add(3*time.Second)
	invalid.Percent = math.NaN()
	for _, test := range []struct {
		name   string
		sample *PlacementCPU
		window int
		want   bool
	}{
		{"complete", &good, 10, true},
		{"stale", &stale, 10, false},
		{"short window", &short, 10, false},
		{"future sample", &future, 10, false},
		{"invalid CPU", &invalid, 10, false},
		{"missing telemetry", nil, 10, false},
		{"disabled", &good, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if observed := test.sample.Fresh(now, test.window); observed != test.want {
				t.Fatalf("Fresh() = %t, want %t", observed, test.want)
			}
		})
	}
}
