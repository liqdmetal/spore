package mailbox

// A MESSAGE WITH NO DELIVERY KEY WAS SILENTLY DEDUPLICATED AGAINST EVERY OTHER.
//
// `keyOf` answers "" for a record carrying neither a TxID nor a CID. An empty
// string is a perfectly good map key, so the first keyless record indexed "" and
// every later keyless Add matched it and returned nil -- a SUCCESS the caller
// cannot tell from a duplicate, over a message that was never written.
//
// MEASURED 2026-12-19 at f746703c by driving the real MessageLog: two Adds of
// keyless messages both returned nil and All() returned ONE. The same collision
// is reachable from disk: a keyless LEGACY PLAINTEXT line left in messages.log
// indexed "", after which every later keyless Add vanished while a keyed Add
// went through normally -- so the loss was invisible to the caller and showed up
// only as a mailbox quietly holding less than was delivered.
//
// This is ABSENT-vs-ZERO on the identity axis: "no delivery key" was read as
// "the same delivery key as the last one". A record that cannot be addressed
// cannot be deduplicated either.
//
// The arms below deliberately do NOT name ErrNoDeliveryKey, because three
// existing negative controls in this package compile it against the PRE-FIX
// tree through `go test -overlay`, and naming that symbol there is a BUILD
// failure -- a control that dies of a build error has measured nothing. This
// file cost three controls before that was noticed. The refusal is pinned by
// `err == nil` instead, which compiles on both trees.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openKeylessProbeLog(t *testing.T) (*MessageLog, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	log, err := OpenLog(path, make([]byte, 32))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	return log, path
}

// GUARD. A keyless message must not be stored, and the refusal must be an error
// rather than a silent success.
func TestAddRefusesMessageWithNoDeliveryKey(t *testing.T) {
	log, _ := openKeylessProbeLog(t)
	err := log.Add(Message{Kind: "text", Text: "no ids at all",
		ReceivedAt: time.Now().Unix()})
	if err == nil {
		t.Fatal("Add accepted a message carrying neither a TxID nor a CID: " +
			"it has no delivery key, so it can be neither addressed nor " +
			"deduplicated, and a nil error says it was stored")
	}
	all, readErr := log.All()
	if readErr != nil {
		t.Fatalf("All: %v", readErr)
	}
	if len(all) != 0 {
		t.Fatalf("Add refused the message but %d record(s) are on disk: %+v",
			len(all), all)
	}
}

// GUARD. The pre-fix behaviour was not "refused" but "deduplicated": the SECOND
// keyless Add vanished into the first. Both must be refused, and neither stored.
func TestSecondKeylessMessageIsNotSilentlyDropped(t *testing.T) {
	log, _ := openKeylessProbeLog(t)
	first := log.Add(Message{Kind: "text", Text: "first"})
	second := log.Add(Message{Kind: "text", Text: "second"})
	if first == nil || second == nil {
		t.Fatalf("a keyless Add returned nil (first=%v second=%v): "+
			"pre-fix both returned nil and only ONE record reached the log, "+
			"so a caller counting successes was counting a message that was "+
			"never written", first, second)
	}
	all, _ := log.All()
	if len(all) != 0 {
		t.Fatalf("All() = %d, want 0: nothing keyless may be stored", len(all))
	}
	// Weighted so this line reads the same before and after: the pre-fix tree
	// stores exactly one, which is the number this arm refuses.
	if len(all) == 1 {
		t.Fatalf("All() = 1 after two keyless Adds -- this is the pre-fix " +
			"collision, where the second message was deduped against the first")
	}
}

// GUARD. The collision also arrives from DISK: a keyless legacy plaintext line
// indexes "", so a keyless Add that follows is dropped before it is written.
// With the refusal in place no keyless record can create that index entry, and
// the keyed Add after it is unaffected.
func TestKeylessLegacyLineDoesNotSwallowKeyedAdds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.log")
	legacy := `{"kind":"text","text":"old record with no ids"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy line: %v", err)
	}
	log, err := OpenLog(path, make([]byte, 32))
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	// The legacy record IS present and indexed under the empty key; that is a
	// fact about the file, not something this fix can retroactively remove.
	if !log.Has("") {
		t.Fatal("the legacy keyless line did not index an empty key, so this " +
			"arm no longer reproduces the shape it describes")
	}
	if err := log.Add(Message{Kind: "text", Text: "keyless after legacy"}); err == nil {
		t.Fatal("a keyless Add after a keyless legacy line returned nil: " +
			"it collided with the legacy record's empty key and was dropped")
	}
	keyed := Message{Kind: "text", Text: "a real new message",
		TxID: "tx-abc", ReceivedAt: time.Now().Unix()}
	if err := log.Add(keyed); err != nil {
		t.Fatalf("Add with a TxID errored: %v", err)
	}
	all, _ := log.All()
	if len(all) != 2 {
		t.Fatalf("All() = %d, want 2 (the legacy record plus the keyed one): "+
			"%+v", len(all), all)
	}
}

// CONTROL, both trees. A keyed message must still be stored exactly once, and a
// duplicate must stay a no-op. Without this, "refuse everything" would satisfy
// the guards above.
func TestControlKeyedAddStillStoresAndDedupes(t *testing.T) {
	log, _ := openKeylessProbeLog(t)
	msg := Message{Kind: "text", Text: "hello", TxID: "tx-1",
		ReceivedAt: time.Now().Unix()}
	if err := log.Add(msg); err != nil {
		t.Fatalf("Add(tx-1) errored: %v", err)
	}
	if err := log.Add(msg); err != nil {
		t.Fatalf("Add(tx-1) again errored: %v", err)
	}
	all, _ := log.All()
	if len(all) != 1 {
		t.Fatalf("All() = %d, want 1: a keyed message must be stored once and "+
			"its duplicate must stay a no-op", len(all))
	}
	// And a CID-only message is keyed too.
	cidMsg := Message{Kind: "long", Text: "body", CID: "cid-9"}
	if err := log.Add(cidMsg); err != nil {
		t.Fatalf("Add(cid-9) errored: %v", err)
	}
	all, _ = log.All()
	if len(all) != 2 {
		t.Fatalf("All() = %d, want 2 after a CID-keyed Add", len(all))
	}
}
