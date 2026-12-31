package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestZanoConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits")
	}
	dir := t.TempDir()
	path, key := filepath.Join(dir, "config.json"), filepath.Join(dir, "jwt")
	if err := os.WriteFile(key, []byte(strings.Repeat("s", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{"wallet_rpc": "127.0.0.1:12119", "node_rpc": "127.0.0.1:12111", "address": "Zx" + strings.Repeat("a", 95), "jwt_file": key}
	write := func() {
		t.Helper()
		b, _ := json.Marshal(cfg)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	w, err := configuredWallet("zano", "", path)
	if err != nil || w.canSend() {
		t.Fatal("expected receive only", err)
	}
	for _, args := range [][2]string{{"namada", ""}, {"zano", "adapter"}} {
		if _, err := configuredWallet(args[0], args[1], path); err == nil {
			t.Fatal("accepted ambiguous config")
		}
	}
	cfg["recipient"] = "Zx" + strings.Repeat("b", 95)
	write()
	w, err = configuredWallet("zano", "", path)
	if err != nil || !w.canSend() {
		t.Fatal(err)
	}
	cfg["node_rpc"] = "192.0.2.1:12111"
	write()
	if _, err := configuredWallet("zano", "", path); err == nil {
		t.Fatal("accepted remote node")
	}
	cfg["node_rpc"] = "127.0.0.1:12111"
	write()
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := configuredWallet("zano", "", path); err == nil {
		t.Fatal("accepted public key file")
	}
}
