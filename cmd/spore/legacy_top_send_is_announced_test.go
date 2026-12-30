package main

import (
	"strings"
	"testing"
)

// TestLegacyTopSendIsAnnounced: the top-level `spore send` mailbox-session
// path predates the 0xE2 X3DH + Double Ratchet path, has no sender pins, and
// takes its plaintext via -msg (argv). P1-4 allows it to keep working only if
// it is labeled legacy, so the banner must print on every invocation and the
// help line must say LEGACY.
func TestLegacyTopSendIsAnnounced(t *testing.T) {
	bin := buildSporeBinary(t)

	out, _ := runSpore(t, bin, "send")
	for _, want := range []string{
		"LEGACY",
		"not the forward-private E2 path",
		"spore msg send-e2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("`spore send` output lacks %q:\n%s", want, out)
		}
	}

	usageOut, _ := runSpore(t, bin)
	var sendLine string
	for _, line := range strings.Split(usageOut, "\n") {
		if strings.Contains(line, "  spore send -to ADDR") {
			sendLine = line
			break
		}
	}
	if sendLine == "" {
		t.Fatalf("usage output has no `spore send` line:\n%s", usageOut)
	}
	if !strings.Contains(sendLine, "LEGACY") || !strings.Contains(sendLine, "NOT forward-private E2") {
		t.Errorf("usage `spore send` line is not labeled legacy: %q", sendLine)
	}
}
