package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/liqdmetal/spore/internal/zano"
	"io"
	"os"
	"path/filepath"
)

func configuredWallet(name, adapter, path string) (*testWallet, error) {
	if path == "" {
		return newTestWallet(name, adapter)
	}
	if name != "zano" || adapter != "" || !filepath.IsAbs(path) {
		return nil, errors.New("use an absolute -zano-config with zano only, without -test-wallet")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cfg struct {
		Wallet    string `json:"wallet_rpc"`
		Node      string `json:"node_rpc"`
		Address   string `json:"address"`
		Recipient string `json:"recipient"`
		JWT       string `json:"jwt_file"`
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || !filepath.IsAbs(cfg.JWT) {
		return nil, errors.New("invalid Zano config or JWT file path")
	}
	key, err := os.Open(cfg.JWT)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	info, err := key.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("zano: private JWT file required (chmod 600)")
	}
	secret, err := io.ReadAll(io.LimitReader(key, 4097))
	if err != nil || len(secret) > 4096 {
		return nil, errors.New("zano: invalid JWT file")
	}
	t, err := zano.NewTestnet(cfg.Wallet, cfg.Node, cfg.Address, cfg.Recipient, bytes.TrimSpace(secret))
	if err != nil {
		return nil, err
	}
	return &testWallet{network: "zano", native: t}, nil
}
func (w *testWallet) canSend() bool { return w != nil && (w.native == nil || w.native.CanSend()) }
