package controlplane

import (
	"context"
	"errors"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/georecovery"
	"github.com/Weichwolf/ocean/internal/service"
	clientv3 "go.etcd.io/etcd/client/v3"
)

type geoRecoverySettings struct {
	config.Server
	Etcd etcdConfig `json:"etcd"`
}

// LoadGeoRecovery binds the geo writer authority to its dedicated quorum.
func LoadGeoRecovery(path string) (config.Server, service.Hooks, error) {
	settings, err := config.Load(path, geoRecoverySettings{})
	if err != nil {
		return config.Server{}, service.Hooks{}, err
	}
	if err := settings.Server.Validate(); err != nil {
		return config.Server{}, service.Hooks{}, err
	}
	if settings.TLS == nil || settings.TLS.ClientCAFile == "" || settings.TLS.OptionalClientCA {
		return config.Server{}, service.Hooks{}, errors.New("geo recovery requires mutual TLS and a dedicated client CA")
	}
	endpoints := make(map[string]bool, len(settings.Etcd.Endpoints))
	for _, endpoint := range settings.Etcd.Endpoints {
		endpoints[endpoint] = true
	}
	if len(endpoints) < 3 || len(endpoints) != len(settings.Etcd.Endpoints) {
		return config.Server{}, service.Hooks{}, errors.New("geo recovery requires at least three distinct authority endpoints")
	}
	connection, err := settings.Etcd.clientConfig()
	if err != nil {
		return config.Server{}, service.Hooks{}, err
	}
	client, err := clientv3.New(connection)
	if err != nil {
		return config.Server{}, service.Hooks{}, err
	}
	authority := georecovery.NewAuthority(client)
	return settings.Server, service.Hooks{Startup: func(ctx context.Context) error {
		membership, err := client.MemberList(ctx)
		if err != nil {
			return err
		}
		voters := 0
		for _, member := range membership.Members {
			if !member.IsLearner {
				voters++
			}
		}
		if voters < 3 {
			return errors.New("geo recovery requires a dedicated quorum with at least three voters")
		}
		return authority.Ready(ctx)
	}, Readiness: authority.Ready, Handler: authority.Handler(), Close: client.Close}, nil
}
