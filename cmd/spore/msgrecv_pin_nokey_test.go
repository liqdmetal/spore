package main

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMsgRecvPinWithoutKeyRefusesToStart(t *testing.T) {
	if os.Getenv("SPORE_MSGRECV_PIN_NO_KEY_CHILD") == "1" {
		fs := flag.NewFlagSet("msg recv", flag.ContinueOnError)
		fs.String("key", "", "receiver key")
		fs.String("pin", "", "pinned sender key")
		fs.Bool("allow-unauthenticated-dero", false, "DERO compatibility opt-in")
		_ = fs.Set("pin", strings.Repeat("11", 32))
		_ = secureRecvCodec(fs, "evm")
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestMsgRecvPinWithoutKeyRefusesToStart$")
	cmd.Env = append(os.Environ(), "SPORE_MSGRECV_PIN_NO_KEY_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("pin without key started receive: %s", out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "without -key") {
		t.Fatalf("refusal did not explain missing key: %s", out)
	}
}
