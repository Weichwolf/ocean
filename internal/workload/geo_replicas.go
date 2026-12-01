package workload

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	GeoReplicaSetType       = "Ocean.Compute/geoReplicaSets"
	GeoReplicaSetAPIVersion = "2026-11-01"
)

var geoTargetLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var ErrInvalidGeoReplicaSet = errors.New("geo replica sets require two to four distinct approved target farms and at most sixteen stateless slots")

type GeoReplicaSetSpec struct {
	Location   string                  `json:"location"`
	Properties GeoReplicaSetProperties `json:"properties"`
}

type GeoReplicaSetProperties struct {
	Targets []GeoReplicaTarget `json:"targets"`
}

type GeoReplicaTarget struct {
	Farm     string `json:"farm"`
	Grant    string `json:"grant"`
	Replicas int    `json:"replicas"`
	Standby  int    `json:"standby"`
}

func (spec *GeoReplicaSetSpec) Validate(location string) error {
	targets := spec.Properties.Targets
	if spec.Location != location || len(targets) < 2 || len(targets) > 4 {
		return ErrInvalidGeoReplicaSet
	}
	seen, total := make(map[string]bool, len(targets)), 0
	for _, target := range targets {
		if target.Farm == location || !geoTargetLabel.MatchString(target.Farm) || !geoTargetLabel.MatchString(target.Grant) ||
			seen[target.Farm] || target.Replicas < 1 || target.Replicas > 16 || target.Standby < 0 || target.Standby > 15 {
			return ErrInvalidGeoReplicaSet
		}
		seen[target.Farm] = true
		total += target.Replicas + target.Standby
	}
	if total > 16 {
		return ErrInvalidGeoReplicaSet
	}
	slices.SortFunc(targets, func(a, b GeoReplicaTarget) int { return strings.Compare(a.Farm, b.Farm) })
	return nil
}
