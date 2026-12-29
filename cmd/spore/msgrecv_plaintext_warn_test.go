package main

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMsgRecvWithoutKeyRefusesToStart(t *testing.T) {
	if os.Getenv("SPORE_MSGRECV_NO_KEY_CHILD") == "1" {
		fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
		fs.String("key", "", "receiver key")
		fs.String("pin", "", "pinned signer")
		fs.Bool("allow-unauthenticated-dero", false, "DERO compatibility opt-in")
		_ = secureRecvCodec(fs, "evm")
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestMsgRecvWithoutKeyRefusesToStart$")
	cmd.Env = append(os.Environ(), "SPORE_MSGRECV_NO_KEY_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("keyless public-chain receive started: %s", out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "without -key") {
		t.Fatalf("refusal did not explain the missing key: %s", out)
	}
}
