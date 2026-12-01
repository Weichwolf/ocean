package georecovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/storage"
)

const volumePath = "/ocean/recovery/v1/tenants/{tenant}/subscriptions/{subscription}/volumes/{volume}"

func (a Authority) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+volumePath, a.serveVolume)
	mux.HandleFunc("PUT "+volumePath, a.serveVolume)
	mux.HandleFunc("POST "+volumePath+"/transfer", a.serveVolume)
	mux.HandleFunc("GET "+volumePath+"/targets/{target}", a.serveReplication)
	return mux
}

type replicationTrust struct {
	State     State  `json:"state"`
	SourceKey []byte `json:"sourceCheckpointPublicKey"`
	TargetKey []byte `json:"targetCheckpointPublicKey"`
}

func (a Authority) serveReplication(w http.ResponseWriter, r *http.Request) {
	farm, _ := recoveryIdentity(r)
	if farm == "" {
		writeError(w, ErrTarget)
		return
	}
	target := r.PathValue("target")
	if r.URL.RawQuery != "" || !storage.ValidID(target) {
		writeError(w, ErrInvalid)
		return
	}
	volume := Volume{Tenant: r.PathValue("tenant"), Subscription: r.PathValue("subscription"), ID: r.PathValue("volume")}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	current, _, err := a.read(ctx, volume)
	if err != nil {
		writeError(w, err)
		return
	}
	source := current.State.Writer.Farm
	replacement, approved := current.Policy.Farms[target]
	if !approved || target == source || (farm != source && farm != target) {
		writeError(w, ErrTarget)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(replicationTrust{State: current.State,
		SourceKey: current.Policy.Farms[source].CheckpointKey, TargetKey: replacement.CheckpointKey})
}

func recoveryIdentity(r *http.Request) (farm string, admin bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return "", false
	}
	name := leaf.URIs[0].String()
	if name == "spiffe://ocean/geo-recovery/admin" {
		return "", true
	}
	if farm, ok := strings.CutPrefix(name, "spiffe://ocean/farms/"); ok && storage.ValidID(farm) {
		return farm, false
	}
	return "", false
}

func (a Authority) serveVolume(w http.ResponseWriter, r *http.Request) {
	farm, admin := recoveryIdentity(r)
	if farm == "" && !admin || r.Method == http.MethodPut && !admin || r.Method == http.MethodPost && admin {
		http.Error(w, "geo recovery identity is not authorized", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid geo recovery request", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	volume := Volume{Tenant: r.PathValue("tenant"), Subscription: r.PathValue("subscription"), ID: r.PathValue("volume")}
	var state State
	var err error
	switch r.Method {
	case http.MethodGet:
		state, err = a.Read(ctx, volume, farm)
	case http.MethodPut:
		policy, decodeErr := config.Decode(http.MaxBytesReader(w, r.Body, 12<<10), Enrollment{})
		if decodeErr != nil {
			writeError(w, ErrInvalid)
			return
		}
		state, err = a.Enroll(ctx, volume, policy)
	case http.MethodPost:
		request, decodeErr := config.Decode(http.MaxBytesReader(w, r.Body, 16<<10), Transfer{})
		if decodeErr != nil {
			writeError(w, ErrInvalid)
			return
		}
		if farm != request.Replacement.Farm {
			writeError(w, ErrTarget)
			return
		}
		state, err = a.Transfer(ctx, volume, request)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(state)
}

func writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrTarget), errors.Is(err, ErrProof):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, ErrUnknown):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, errUnavailable.Error(), http.StatusServiceUnavailable)
	}
}
