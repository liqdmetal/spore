package main

// One fact, two warnings: status.go added its own message-gaps-detail warning
// for a saturated loss ledger after messageGapsCheck had learned to disclose
// the same saturation inside the message-gaps check, so Summary.Warnings
// counted one fact twice.
//
// The fixture below is a real encrypted loss ledger: the status path reads it
// through ratchetwire.ReadOnlyGaps exactly as it would an operator's, so this
// arm measures the built report and its summary rather than a helper in
// isolation.
//
// MEASURED on the pre-fix tree: a ledger at LostTotal 256 with LostTruncated
// set published message-gaps plus message-gaps-detail and Summary.Warnings 2.
// After the repair: one message-gaps warning, Summary.Warnings 1.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// statusGapLedger mirrors the persisted message-gaps.enc payload (loss.go).
type statusGapLedger struct {
	Version       int                      `json:"version"`
	Lost          []ratchetwire.MessageGap `json:"lost"`
	LostTotal     uint64                   `json:"lost_total"`
	LostTruncated bool                     `json:"lost_truncated"`
}

func TestStatusCountsASaturatedLossLedgerOnce(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x52}, 32)
	keyPath := filepath.Join(home, "state.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(statusGapLedger{
		Version: 1,
		Lost: []ratchetwire.MessageGap{{
			SessionID:  [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
			RatchetKey: [32]byte{0xAA},
			N:          1,
			Deadline:   time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		}},
		LostTotal:     256,
		LostTruncated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	protector, err := ratchetwire.NewStateProtector(key)
	if err != nil {
		t.Fatal(err)
	}
	// The persisted ledger id, "gapsv1\0\1" (loss.go gapLedgerID).
	raw, err := protector.Seal([8]byte{'g', 'a', 'p', 's', 'v', '1', 0, 1}, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "message-gaps.enc"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := buildStatusJSONReport(nil, "", home, stateDir, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	var gapChecks []statusJSONCheck
	for _, check := range report.Checks {
		if strings.HasPrefix(check.ID, "message-gaps") {
			gapChecks = append(gapChecks, check)
		}
	}
	if len(gapChecks) != 1 {
		t.Fatalf("a saturated ledger produced %d message-gaps check(s) and Summary.Warnings %d, so one fact is counted twice: %+v", len(gapChecks), report.Summary.Warnings, gapChecks)
	}
	got := gapChecks[0]
	if got.ID != "message-gaps" {
		t.Fatalf("saturation was published as a separate check %q", got.ID)
	}
	if got.Status != "warning" {
		t.Fatalf("a saturated ledger is a warning, got %q: %q", got.Status, got.Detail)
	}
	if !strings.Contains(got.Detail, "LOWER BOUND") || !strings.Contains(got.Detail, "256 confirmed lost") {
		t.Fatalf("the single warning must carry both the count and its floor: %q", got.Detail)
	}
	if report.Summary.Warnings != 1 {
		t.Fatalf("Summary.Warnings counted the saturation %d time(s), want 1", report.Summary.Warnings)
	}
}
