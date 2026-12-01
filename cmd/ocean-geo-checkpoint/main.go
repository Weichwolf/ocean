package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Weichwolf/ocean/internal/config"
	"github.com/Weichwolf/ocean/internal/georecovery"
	"github.com/Weichwolf/ocean/internal/storage"
)

type settings struct {
	Writer         georecovery.Writer              `json:"writer"`
	Authority      georecovery.AuthorityConnection `json:"authority"`
	Storage        storage.Config                  `json:"storage"`
	SigningKeyFile string                          `json:"signingKeyFile"`
}

func main() {
	mode := flag.String("mode", "", "capture, stage, activate, or deactivate an encrypted recovery checkpoint")
	path := flag.String("config", "", "private local checkpoint worker configuration")
	record := flag.String("record", "", "capture request, source-signed checkpoint, or activation request JSON")
	data := flag.String("data", "", "private path for the encrypted export")
	volumeKey := flag.String("volume-key", "", "owner-only file containing the raw volume key for activation")
	flag.Parse()
	if flag.NArg() != 0 || *path == "" || *record == "" || !validArgs(*mode, *data, *volumeKey) {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	err := run(ctx, *mode, *path, *record, *data, *volumeKey)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ocean-geo-checkpoint:", err)
		os.Exit(1)
	}
}

func validArgs(mode, data, volumeKey string) bool {
	switch mode {
	case "capture", "stage":
		return data != "" && volumeKey == ""
	case "activate":
		return data == "" && volumeKey != ""
	case "deactivate":
		return data == "" && volumeKey == ""
	default:
		return false
	}
}

func run(ctx context.Context, mode, path, record, data, volumeKey string) error {
	settings, err := config.Load(path, settings{})
	if err != nil {
		return err
	}
	disk, err := storage.Open(settings.Storage)
	if err != nil {
		return err
	}
	worker := georecovery.ReplicaWorker{Writer: settings.Writer, Storage: disk}
	if mode == "deactivate" {
		request, err := config.Load(record, georecovery.ActivationRequest{})
		if err != nil {
			return err
		}
		return worker.Deactivate(ctx, request)
	}
	client, err := georecovery.OpenAuthority(settings.Authority)
	if err != nil {
		return err
	}
	worker.Authority = client
	if mode == "activate" {
		return activate(ctx, worker, record, volumeKey)
	}
	key, err := signingKey(settings.SigningKeyFile)
	if err != nil {
		return err
	}
	defer clear(key)
	worker.Key = key
	var signed georecovery.SignedCheckpoint
	if mode == "capture" {
		signed, err = capture(ctx, worker, record, data)
	} else {
		signed, err = stage(ctx, worker, record, data)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(signed)
}

func activate(ctx context.Context, worker georecovery.ReplicaWorker, record, keyFile string) error {
	request, err := config.Load(record, georecovery.ActivationRequest{})
	if err != nil {
		return err
	}
	file, err := privateInput(keyFile)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	key, err := io.ReadAll(io.LimitReader(file, storage.KeySize+1))
	defer clear(key)
	if err != nil {
		return err
	}
	mounted, err := worker.Activate(ctx, request, key)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(mounted)
}

func signingKey(path string) (ed25519.PrivateKey, error) {
	file, err := privateInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1024))
	defer clear(data)
	if err != nil || len(data) >= 1024 {
		return nil, errors.New("invalid checkpoint signing key file")
	}
	block, tail := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(tail) != 0 {
		return nil, errors.New("checkpoint signing requires an Ed25519 PKCS8 PEM key")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes)
	key, ok := value.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("checkpoint signing requires an Ed25519 key")
	}
	return key, nil
}

func capture(ctx context.Context, worker georecovery.ReplicaWorker, record, data string) (georecovery.SignedCheckpoint, error) {
	request, err := config.Load(record, georecovery.ReplicaRequest{})
	if err != nil {
		return georecovery.SignedCheckpoint{}, err
	}
	file, err := os.OpenFile(data, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return georecovery.SignedCheckpoint{}, err
	}
	signed, err := worker.Capture(ctx, request, file)
	if err := errors.Join(err, file.Close()); err != nil {
		return georecovery.SignedCheckpoint{}, errors.Join(err, os.Remove(data))
	}
	return signed, nil
}

func stage(ctx context.Context, worker georecovery.ReplicaWorker, record, data string) (georecovery.SignedCheckpoint, error) {
	signed, err := config.Load(record, georecovery.SignedCheckpoint{})
	if err != nil {
		return georecovery.SignedCheckpoint{}, err
	}
	file, err := privateInput(data)
	if err != nil {
		return georecovery.SignedCheckpoint{}, err
	}
	defer func() { _ = file.Close() }()
	return worker.Stage(ctx, signed, file)
}

func privateInput(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.Join(errors.New("checkpoint input requires an owner-only regular file"), err, file.Close())
	}
	return file, nil
}
