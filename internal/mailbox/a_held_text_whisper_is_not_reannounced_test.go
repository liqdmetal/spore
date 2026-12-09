package mailbox

// A HELD TEXT WHISPER WAS RE-ANNOUNCED ON EVERY RE-SCAN.
//
// Roadmap P0-3 states the requirement in the product's own words: "the mailbox
// must not hand out the same message twice". `a21c127` fixed the LONG path: a
// pointer whose body this mailbox already holds returns NO messages, because
// `RunScanner` feeds every returned message to the notify callback and
// re-announcing mail the recipient already has is the defect that fix removed.
//
// `receiveLongOutcome` states it directly:
//
//	if m.log.Has(keyOf(Message{CID: cid})) {
//		return nil, true, nil // already delivered this body
//	}
//
// The TEXT branch never got the same rule. It computed `had` -- the answer to
// exactly this question -- and then returned the record anyway.
//
// MEASURED 2026-12-09 at d616d7e on DESKTOP-V52NF2O, driving the real
// `deliverOutcome` twice over one canonical text payload:
//
//	first   msgs=1 accepted=true alreadyHeld=false
//	re-post msgs=1 accepted=true alreadyHeld=true
//
// and through the real `RunScanner` over a chain that keeps returning that one
// incoming payload, with a watch interval of a few milliseconds:
//
//	NOTIFICATIONS within one run: N   stored=1
//
// The store was always right -- one row, both paths -- so the bug was invisible
// to every count. Only the ANNOUNCEMENT doubled, and a recipient's notification
// firing repeatedly for mail they have had since the first scan is the kind of
// defect a count of rows cannot see.
//
// WHY `accepted` STAYS TRUE. The two facts a caller needs are separate: `accepted`
// answers "is this body durably mine", which decides whether a burner may erase
// the on-chain slot; `msgs` answers "what should I announce now". A held whisper
// is durably ours and must still compost its slot -- it is the remaining chain
// copy that P0-5 is about. Folding the announce decision into `accepted` would
// reintroduce the safe-half-wins bug that `a21c127` and `59eebef5` both fixed.
//
// WHAT THIS PIN DOES NOT CHANGE. A DIFFERENT text payload still delivers and
// still returns one message; a payload that is not ours returns none and is not
// accepted; and the long path behaves exactly as `a21c127` left it. The store
// is untouched, so this is not a dedupe change -- it is an announcement change.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// preFixDeliverOutcomeBlob is internal/mailbox/deliver_outcome.go as it stood
// before this change: the text branch returns the record on a held re-post.
const preFixDeliverOutcomeBlob = "f06177898d772e1ffba45ee08e91c3462dc901dc"

// preFixTextReturnsRecord is present only BEFORE the fix.
const preFixTextReturnsRecord = `return deliverOutcome{msgs: []Message{msg}, accepted: true, alreadyHeld: had}, nil`

func textIncoming(t *testing.T, text, txid string) chain.Incoming {
	t.Helper()
	return chain.Incoming{
		TxID:    txid,
		Sender:  "alice",
		Payload: whisper.EncodeTextCanonical(text),
	}
}

// TestAHeldTextWhisperIsNotReAnnounced is THE GUARD. It fails at d616d7e: the
// second delivery of one text payload returns the record as a new message.
func TestAHeldTextWhisperIsNotReAnnounced(t *testing.T) {
	m := openMailbox(t)
	inc := textIncoming(t, "a short whisper", "tx-text-1")

	first, err := m.deliverOutcome(context.Background(), inc,
		whisper.CanonicalCodec{}, nil)
	if err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	if len(first.msgs) != 1 {
		t.Fatalf("first delivery returned %d message(s), want 1", len(first.msgs))
	}
	if !first.accepted {
		t.Fatal("first delivery is not accepted; a burner would leave the slot")
	}
	if first.alreadyHeld {
		t.Fatal("first delivery reports alreadyHeld, so the held flag is wrong")
	}

	second, err := m.deliverOutcome(context.Background(), inc,
		whisper.CanonicalCodec{}, nil)
	if err != nil {
		t.Fatalf("re-post: %v", err)
	}
	if len(second.msgs) != 0 {
		t.Fatalf("A HELD TEXT WHISPER WAS RE-ANNOUNCED: the re-post returned %d "+
			"message(s). RunScanner feeds every returned message to the notify "+
			"callback, so a restart tells the recipient about mail they already "+
			"have. The long path returns none for exactly this reason (a21c127).",
			len(second.msgs))
	}
	if !second.accepted {
		t.Fatal("a re-post of a body we hold is NOT accepted; a burner would then " +
			"leave its slot on chain, which is the defect a21c127 pins")
	}
	if !second.alreadyHeld {
		t.Fatal("alreadyHeld is false for a re-post of a text we hold, so the " +
			"only flag that could explain the empty result is wrong too")
	}
}

// TestAControlAHeldTextIsStillOneRow proves the fix did not become a dedupe
// change: the store must hold exactly one record across both deliveries.
func TestAControlAHeldTextIsStillOneRow(t *testing.T) {
	m := openMailbox(t)
	inc := textIncoming(t, "a short whisper", "tx-text-1")
	for i := 0; i < 3; i++ {
		if _, err := m.deliverOutcome(context.Background(), inc,
			whisper.CanonicalCodec{}, nil); err != nil {
			t.Fatalf("delivery %d: %v", i+1, err)
		}
	}
	all, _ := m.List()
	if len(all) != 1 {
		t.Fatalf("three deliveries of one text stored %d record(s), want 1 (%s)",
			len(all), describeRecords(all))
	}
	if all[0].TxID != "tx-text-1" {
		t.Fatalf("the text record lost its txid: %q", all[0].TxID)
	}
}

// TestAControlADifferentTextStillDelivers separates "do not re-announce" from
// "do not announce": different bytes under a different txid must still land.
func TestAControlADifferentTextStillDelivers(t *testing.T) {
	m := openMailbox(t)
	if _, err := m.deliverOutcome(context.Background(),
		textIncoming(t, "first whisper", "tx-a"), whisper.CanonicalCodec{}, nil); err != nil {
		t.Fatalf("first: %v", err)
	}
	got, err := m.deliverOutcome(context.Background(),
		textIncoming(t, "second whisper", "tx-b"), whisper.CanonicalCodec{}, nil)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if len(got.msgs) != 1 {
		t.Fatalf("a DIFFERENT text returned %d message(s), want 1; the fix must "+
			"not suppress first delivery", len(got.msgs))
	}
	if got.alreadyHeld {
		t.Fatal("a different text reports alreadyHeld, so the flag is not about " +
			"identity at all")
	}
}

// TestAControlAPayloadThatIsNotOursIsNotAccepted is the separation arm in the
// other direction: the empty result must not be reachable by being not-ours.
func TestAControlAPayloadThatIsNotOursIsNotAccepted(t *testing.T) {
	m := openMailbox(t)
	inc := chain.Incoming{TxID: "tx-x", Payload: chain.Payload("nope, not a spore payload")}
	got, err := m.deliverOutcome(context.Background(), inc, whisper.CanonicalCodec{}, nil)
	if err != nil {
		t.Fatalf("not-ours: %v", err)
	}
	if got.accepted {
		t.Fatal("a payload that is not ours was reported accepted; a burner would " +
			"erase another mailbox's slot")
	}
	if len(got.msgs) != 0 {
		t.Fatalf("a payload that is not ours returned %d message(s), want 0", len(got.msgs))
	}
}

// TestAControlTheLongPathStillReturnsNothing proves the sibling rule this fix
// copies still holds, so the two paths cannot drift apart again.
func TestAControlTheLongPathStillReturnsNothing(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "held body is not re-announced")
	inc := pointerIncoming(t, ptr, "tx-long")

	if got := deliverAt(t, m, inc, transport.Fetch); len(got) != 1 {
		t.Fatalf("first long delivery returned %d message(s), want 1", len(got))
	}
	if got := deliverAt(t, m, inc, transport.Fetch); len(got) != 0 {
		t.Fatalf("a held body was re-announced: %d message(s), want 0", len(got))
	}
}

// TestTheScannerAnnouncesAHeldTextOnce drives the real always-on scan path,
// which is the surface the defect actually reached: one payload, many scans.
func TestTheScannerAnnouncesAHeldTextOnce(t *testing.T) {
	m := openMailbox(t)
	inc := textIncoming(t, "restart me", "tx-text-r")
	c := &fakeChain{incoming: []chain.Incoming{inc}}

	var mu sync.Mutex
	notes := 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.RunScanner(ctx, c, whisper.CanonicalCodec{},
			chain.WatchOpts{MinHeight: 0, Interval: time.Millisecond}, nil,
			func(Message) { mu.Lock(); notes++; mu.Unlock() }, nil)
	}()

	// Give the scanner many scan opportunities over the ONE payload.
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		n := notes
		mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("the scanner never announced the text payload")
		case <-time.After(time.Millisecond):
		}
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done

	mu.Lock()
	got := notes
	mu.Unlock()
	if got != 1 {
		t.Fatalf("the scanner announced ONE text payload %d time(s), want 1; "+
			"every scan after the first re-announced mail the recipient already "+
			"has", got)
	}
	if n, _ := m.Count(); n != 1 {
		t.Fatalf("stored = %d, want 1", n)
	}
}

// TestThePreFixTextPathDidReAnnounce is THE CONTROL, by value on the pinned
// pre-fix blob. It must reproduce the defect -- return the record on a held
// re-post -- or the guard above measures nothing.
func TestThePreFixTextPathDidReAnnounce(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root := repoRoot(t)

	raw, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixDeliverOutcomeBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v, so this control cannot "+
			"run and the guard is unproven", preFixDeliverOutcomeBlob, err)
	}
	source := string(raw)
	// Aim the pin: it must be the pre-fix text branch and must not already carry
	// the fixed form.
	if !strings.Contains(source, preFixTextReturnsRecord) {
		t.Fatalf("the pinned blob does not carry the pre-fix text return; the pin "+
			"is aimed at the wrong artifact. blob=%s", preFixDeliverOutcomeBlob)
	}
	if strings.Contains(source, "stored := []Message{msg}") {
		t.Fatalf("the pinned blob already contains the fixed text branch, so it "+
			"cannot be a negative control. blob=%s", preFixDeliverOutcomeBlob)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "deliver_outcome.go")
	if err := os.WriteFile(replacement, raw, 0o600); err != nil {
		t.Fatalf("write pre-fix deliver_outcome.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "deliver_outcome.go"): replacement,
		},
	}
	blob, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/", "-count=1",
		"-run", "^TestAHeldTextWhisperIsNotReAnnounced$", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the guard measures "+
			"nothing. blob=%s output=%s", preFixDeliverOutcomeBlob, text)
	}
	// Fail BY VALUE: the guard's own assertion must fire. A build error is a
	// failure by ABSENCE and proves nothing about behaviour.
	if !strings.Contains(text, "A HELD TEXT WHISPER WAS RE-ANNOUNCED") {
		t.Fatalf("the pre-fix tree failed, but not on the guard's assertion -- this "+
			"control measured a build or setup failure instead of the defect. "+
			"blob=%s output=%s", preFixDeliverOutcomeBlob, text)
	}
}
