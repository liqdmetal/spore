package main

// A status report whose confirmed loss could not be persisted was dropped
// entirely.
//
// MEASURED on the pre-fix tree (HEAD status.go): the message-gaps chain ended
//
//	if err != nil {
//		add("message-gaps", "error", ...)
//	} else if gaps.LossPersistenceError != "" {
//	} else {
//		gapStatus, gapDetail, gapAction := messageGapsCheck(gaps)
//		...
//	}
//
// An empty branch, immediately followed by the else it was supposed to feed.
// A report carrying LossPersistenceError therefore added NO message-gaps check
// at all, and messageGapsCheck's own error arm had zero reachable callers.
//
// addMessageGapsCheck is the seam where a gap report becomes a check, so the
// arm below measures the published check rather than the shape of the if-chain.

import (
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func TestStatusRoutesALossPersistenceErrorIntoMessageGapsCheck(t *testing.T) {
	checks := map[string]statusJSONCheck{}
	var warnings, errors int
	add := func(id, status, detail, action string) {
		checks[id] = statusJSONCheck{ID: id, Status: status, Detail: detail, NextAction: action}
		switch status {
		case "warning":
			warnings++
		case "error":
			errors++
		}
	}

	addMessageGapsCheck(add, ratchetwire.GapReport{LossPersistenceError: "write failed: disk full"})

	got, ok := checks["message-gaps"]
	if !ok {
		t.Fatalf("a persistence failure published no message-gaps check at all: %+v", checks)
	}
	if got.Status != "error" {
		t.Fatalf("unpersisted loss must rank as an error, got %q: %q", got.Status, got.Detail)
	}
	if !strings.Contains(got.Detail, "disk full") {
		t.Fatalf("the persistence cause was dropped: %q", got.Detail)
	}
	if strings.Contains(got.Detail, "LOWER BOUND") {
		t.Fatalf("an uncapped report must not claim a floor: %q", got.Detail)
	}
	if errors != 1 || warnings != 0 {
		t.Fatalf("one fact counted as %d error(s) and %d warning(s), want 1 and 0", errors, warnings)
	}
}

// A report can carry BOTH causes at once: the ledger write failed AND the
// recorded identities hit the cap, so LostTotal is a floor imposed by the cap
// on top of an unpersisted total. messageGapsCheck returns early on the
// persistence error, so before this arm the saturation sentence was never
// added and the combined fact disappeared from the HUD entirely.
func TestStatusKeepsTheSaturationFloorOnAPersistenceError(t *testing.T) {
	var published []statusJSONCheck
	add := func(id, status, detail, action string) {
		published = append(published, statusJSONCheck{ID: id, Status: status, Detail: detail, NextAction: action})
	}

	addMessageGapsCheck(add, ratchetwire.GapReport{
		LossPersistenceError: "write failed: disk full",
		Lost:                 make([]ratchetwire.MessageGap, 1),
		LostTotal:            256,
		LostTruncated:        true,
	})

	if len(published) != 1 {
		t.Fatalf("one report published %d message-gaps check(s), not one: %+v", len(published), published)
	}
	got := published[0]
	if got.Status != "error" {
		t.Fatalf("unpersisted loss must rank as an error, got %q", got.Status)
	}
	for _, want := range []string{"disk full", "LOWER BOUND", "256"} {
		if !strings.Contains(got.Detail, want) {
			t.Fatalf("the single check dropped %q: %q", want, got.Detail)
		}
	}
}
