package arm

import (
	"context"
	"errors"
	"net/http"

	"github.com/Weichwolf/ocean/internal/workload"
)

var ErrGeoTarget = errors.New("one of the requested target farms is outside the approved federation")

type GeoReplicaSetStore interface {
	PutGeoReplicaSet(context.Context, SubscriptionScope, string, ResourceAddress, workload.GeoReplicaSetSpec) (InventoryResource, *Operation, error)
	DeleteGeoReplicaSet(context.Context, SubscriptionScope, string, ResourceAddress) (*Operation, error)
}

func (s Server) geoReplicaSet(ctx context.Context, w http.ResponseWriter, r *http.Request, scope SubscriptionScope,
	actor, reader, group, name string) {
	if s.GeoReplicaSets == nil {
		writeError(w, http.StatusNotFound, "InvalidResourceType", "Geo replica sets are unavailable in this farm.")
		return
	}
	if !workload.ValidReplicaSetName(name) {
		writeError(w, http.StatusBadRequest, "InvalidResourceId", "Use a supported replica set name.")
		return
	}
	if _, ok := readQuery(w, r, workload.GeoReplicaSetAPIVersion, nil); !ok {
		return
	}
	address := ResourceAddress{Group: group, Path: workload.GeoReplicaSetType + "/" + name}
	switch r.Method {
	case http.MethodGet:
		result, err := s.Inventory.GetInventoryResource(ctx, scope, reader, address)
		if err != nil {
			inventoryError(w, err)
		} else if result == nil {
			writeError(w, http.StatusNotFound, "ResourceNotFound", "The geo replica set does not exist.")
		} else {
			writeJSON(w, http.StatusOK, result.view(scope))
		}
	case http.MethodPut:
		var spec workload.GeoReplicaSetSpec
		if strictJSON(http.MaxBytesReader(w, r.Body, 12<<10), &spec) != nil || spec.Validate(s.Location) != nil {
			writeError(w, http.StatusBadRequest, "InvalidGeoReplicaSet", workload.ErrInvalidGeoReplicaSet.Error())
			return
		}
		resource, op, err := s.GeoReplicaSets.PutGeoReplicaSet(ctx, scope, actor, address, spec)
		if errors.Is(err, ErrGeoTarget) {
			writeError(w, http.StatusBadRequest, "UnapprovedTargetFarm", err.Error())
		} else if err != nil {
			s.replicaSetError(w, err)
		} else if op != nil && op.Status == OperationInProgress {
			s.acceptOperation(w, scope, *op)
		} else {
			writeJSON(w, http.StatusOK, resource.view(scope))
		}
	case http.MethodDelete:
		op, err := s.GeoReplicaSets.DeleteGeoReplicaSet(ctx, scope, actor, address)
		if err != nil {
			s.replicaSetError(w, err)
		} else if op == nil {
			w.WriteHeader(http.StatusNoContent)
		} else {
			s.acceptOperation(w, scope, *op)
		}
	default:
		methodNotAllowed(w, "GET, PUT, DELETE")
	}
}
