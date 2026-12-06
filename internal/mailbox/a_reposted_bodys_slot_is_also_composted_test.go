package mailbox

// A RE-POSTED BODY'S SECOND ON-CHAIN SLOT WAS LEFT ON CHAIN FOR EVER.
//
// See deliver_outcome.go for the defect and the fix. This file is the PIN: it
// fails on the pinned pre-fix tree and passes after, and its negative control
// re-runs the guard against that tree through `go test -overlay` and requires it
// to fail BY VALUE on the guard's own assertion.
//
// THE ARM THAT MATTERS IS THE ONE THAT MUST NOT MOVE. Two of the three outcomes
// a payload can have look identical from the old return value -- "not ours" and
// "ours, already held both produce no messages" -- and only one of them may
// burn. Fixing the second by burning on the message count would erase another
// mailbox's mail; fixing it by burning unconditionally would re-introduce the
// regression f4835f4 closed (a transient fetch failure destroying the only
// remaining copy). Both are pinned here, so the fix cannot buy the repost arm by
// breaking either.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/whisper"
)

// compostSlotPreFixBlob is HEAD:internal/mailbox/mailbox.go BEFORE this fix. A
// control read off HEAD would become the fix it controls once committed.
const compostSlotPreFixBlob = "85e698a8566325df3076a5f8b675d748c9309528"

// compostSlotGuardName is the arm the overlay control re-runs by name.
const compostSlotGuardName = "TestARepostedBodysSecondSlotIsAlsoComposted"

// compostSlotGuardMessage is the guard's own assertion text. The control requires
// this string in the pre-fix output, so a build or setup failure cannot be
// mistaken for the defect.
const compostSlotGuardMessage = "a re-posted body's second on-chain slot was left on chain"

// errTransient is the exact miss the E2 retry queue exists for: a body store
// that is briefly down. It must never erase a slot.
var errTransient = errors.New("store: 503 transient")

// compostSlotChain serves a fixed list of payloads once and records every burn.
type compostSlotChain struct {
	incs  []chain.Incoming
	burns []string
}

func (b *compostSlotChain) Name() string                                { return "repost-probe" }
func (b *compostSlotChain) Address(ctx context.Context) (string, error) { return "me", nil }
func (b *compostSlotChain) Height(ctx context.Context) (uint64, error)  { return 1, nil }
func (b *compostSlotChain) PostPayload(context.Context, string, chain.Payload, uint64) (chain.PostResult, error) {
	return chain.PostResult{}, nil
}

func (b *compostSlotChain) ListIncoming(ctx context.Context, min uint64) ([]chain.Incoming, error) {
	incs := b.incs
	b.incs = nil
	return incs, nil
}

func (b *compostSlotChain) Burn(ctx context.Context, key string) error {
	b.burns = append(b.burns, key)
	return nil
}

func (b *compostSlotChain) burnedKeys() []string {
	out := make([]string, len(b.burns))
	copy(out, b.burns)
	return out
}

// THE GUARD. One body, two pointers, AutoBurn armed: the message is delivered
// once (correct) and BOTH slots must rot (the fix).
func TestARepostedBodysSecondSlotIsAlsoComposted(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "one body, posted twice")
	first := pointerIncoming(t, ptr, "tx-first")
	first.BurnKey = "slot-first"
	second := pointerIncoming(t, ptr, "tx-second")
	second.BurnKey = "slot-second"

	c := &compostSlotChain{incs: []chain.Incoming{first, second}}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond, AutoBurn: true},
		transport.Fetch, nil, errc)
	<-ctx.Done()

	// PREMISE: the body really was stored exactly once. Without this the arm
	// could pass on a path that stored nothing at all.
	if stored, _ := m.Count(); stored != 1 {
		t.Fatalf("stored = %d, want 1; this arm needs ONE delivered message", stored)
	}
	burns := c.burnedKeys()
	if len(burns) != 2 {
		t.Fatalf("%s: burns=%v want [slot-first slot-second]. The body is durably "+
			"in this mailbox's log, so BOTH pointers are scrap; the second slot is "+
			"a chain record naming a body we already hold and no reaper can find it.",
			compostSlotGuardMessage, burns)
	}
	seen := map[string]bool{}
	for _, k := range burns {
		seen[k] = true
	}
	if !seen["slot-first"] || !seen["slot-second"] {
		t.Fatalf("%s: burns=%v want both slots", compostSlotGuardMessage, burns)
	}
}

// The recipient must NOT be told twice about mail already delivered. The repost
// arm above is satisfied by a path that re-announces the message, and a21c127
// exists because that double notification was a real defect.
func TestARepostedBodyIsAnnouncedOnce(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "one body, announced once")
	first := pointerIncoming(t, ptr, "tx-first")
	second := pointerIncoming(t, ptr, "tx-second")

	var announced int
	c := &compostSlotChain{incs: []chain.Incoming{first, second}}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond},
		transport.Fetch, func(Message) { announced++ }, errc)
	<-ctx.Done()

	if announced != 1 {
		t.Fatalf("announced = %d, want 1; a re-post of a held body must not "+
			"notify the recipient twice", announced)
	}
}

// NOT OURS must still not burn. This is the half the old code got right by
// accident (the safe branch happened to win), and the fix must not trade it.
func TestAPayloadThatIsNotOursIsStillNotBurned(t *testing.T) {
	m := openMailbox(t)
	c := &compostSlotChain{incs: []chain.Incoming{{
		TxID: "tx-not-ours", Sender: "carol", TopoHeight: 7,
		Payload: chain.Payload("this is not a spore payload at all"),
		BurnKey: "slot-somebody-else",
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond, AutoBurn: true},
		nil, nil, errc)
	<-ctx.Done()

	if stored, _ := m.Count(); stored != 0 {
		t.Fatalf("stored = %d, want 0", stored)
	}
	if burns := c.burnedKeys(); len(burns) != 0 {
		t.Fatalf("a payload this mailbox refused was burned: burns=%v. The slot "+
			"belongs to whoever CAN read it.", burns)
	}
}

// A FAILING FETCH must still not burn. f4835f4 exists because a burn fired
// before an asynchronous fetch, erasing the sender's copy while the recipient's
// did not exist. `accepted` is false on error, so the gate skips.
func TestAFailedFetchIsStillNotAcceptedSoItDoesNotBurn(t *testing.T) {
	m, _, payload := burnOrderMailbox(t)
	c := &compostSlotChain{incs: []chain.Incoming{{
		TxID: "tx-fail", Sender: "alice", TopoHeight: 42,
		Payload: payload, BurnKey: "slot-7",
	}}}
	fetch := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		return nil, errTransient
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond, AutoBurn: true},
		fetch, nil, errc)
	<-ctx.Done()

	if stored, _ := m.Count(); stored != 0 {
		t.Fatalf("stored = %d, want 0; this arm needs a FAILING fetch", stored)
	}
	if burns := c.burnedKeys(); len(burns) != 0 {
		t.Fatalf("the fetch failed and the slot was erased anyway: burns=%v. "+
			"The body was never stored, so the slot is the only copy.", burns)
	}
}

// The ACCEPTED flag is what a burner gates on, so it must be true for a re-post
// and false for a payload that is not ours. Stated directly here because the
// scanner arms above could both pass on a coincidence of message counts.
func TestAcceptedIsTrueForARepostAndFalseForNotOurs(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "accepted even when already held")
	inc := pointerIncoming(t, ptr, "tx-a")

	first, err := m.deliverOutcome(context.Background(), inc, whisper.CanonicalCodec{}, transport.Fetch)
	if err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	if !first.accepted || first.alreadyHeld {
		t.Fatalf("first: accepted=%v alreadyHeld=%v, want true/false",
			first.accepted, first.alreadyHeld)
	}
	second, err := m.deliverOutcome(context.Background(), inc, whisper.CanonicalCodec{}, transport.Fetch)
	if err != nil {
		t.Fatalf("re-post: %v", err)
	}
	if !second.accepted {
		t.Fatal("a re-post of a body we hold is NOT accepted; a burner would then " +
			"leave its slot on chain, which is the defect this file pins")
	}
	if !second.alreadyHeld {
		t.Fatal("alreadyHeld is false for a re-post of a body already in the log")
	}
	if len(second.msgs) != 0 {
		t.Fatalf("re-post returned %d messages, want 0; returning them would "+
			"re-announce mail the recipient already has", len(second.msgs))
	}

	notOurs := chain.Incoming{TxID: "tx-x", Payload: chain.Payload("nope, not a spore payload")}
	other, err := m.deliverOutcome(context.Background(), notOurs, whisper.CanonicalCodec{}, nil)
	if err != nil {
		t.Fatalf("not-ours: %v", err)
	}
	if other.accepted {
		t.Fatal("a payload that is not ours was reported accepted; a burner would " +
			"erase another mailbox's slot")
	}
}

// NEGATIVE CONTROL: the pinned pre-fix tree must fail the guard BY VALUE.
//
// Only mailbox.go is replaced, so the package still compiles: the wrapper's
// signature is unchanged, and the new names live in deliver_outcome.go which the
// overlay does not touch.
func TestThePreFixTreeLeavesTheRepostedSlotOnChain(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "-p", compostSlotPreFixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", compostSlotPreFixBlob, err)
	}
	source := string(out)
	if !strings.Contains(source, "func (m *Mailbox) RunScanner(") {
		t.Fatalf("the pinned blob does not carry RunScanner; the pin is aimed at "+
			"the wrong artifact. blob=%s", compostSlotPreFixBlob)
	}
	if !strings.Contains(source, "wantBurn && len(msgs) > 0") {
		t.Fatalf("the pinned blob does not gate the burn on the message count, so "+
			"it cannot be a negative control for this defect. blob=%s", compostSlotPreFixBlob)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "mailbox.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix mailbox.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {filepath.Join(pkgDir, "mailbox.go"): replacement},
	}
	payload, err := json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, payload, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", "^"+compostSlotGuardName+"$", "-overlay", overlayPath, "-count=1")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, runErr := cmd.CombinedOutput()
	text := string(got)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the guard measures "+
			"nothing. blob=%s output=%s", compostSlotPreFixBlob, text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "cannot find") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the pre-fix tree did not compile, so nothing was measured. "+
			"output=%s", text)
	}
	if !strings.Contains(text, compostSlotGuardMessage) {
		t.Fatalf("the pre-fix tree failed, but not on the guard's assertion -- this "+
			"control measured a setup failure instead of the defect. want %q in "+
			"output=%s", compostSlotGuardMessage, text)
	}
}
