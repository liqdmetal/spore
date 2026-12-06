package mailbox

// THE COMPOST PATH ERASED THE ON-CHAIN COPY BEFORE THE MESSAGE WAS DELIVERED.
//
// Roadmap bar 3 is delivery end-to-end, and its delivery-integrity half says a
// message that is read must rot and a message that is NOT read must not. Compost
// has exactly two states and this path collapsed them: the on-chain slot was
// erased on EMISSION, and emission is followed by an asynchronous fetch that can
// fail.
//
// WHY THE TWO PATHS DIFFERED. `ScanHub` has always burned after acceptance, and
// says so in its own words ("Only an ACCEPTING subscriber may burn: burning at
// hub level would erase the on-chain slot after the first mailbox saw it and
// break every other mailbox on this node"). `RunScanner` handed
// `opts.AutoBurn` straight to `chain.Watch`, and `chain.Watch` implements
// AutoBurn by burning the instant it emits -- correct for a caller that already
// has the message, wrong for one that is about to go and fetch it.
//
// MEASURED 2026-12-22 at 90c53d96 on DESKTOP-V52NF2O by driving the real
// RunScanner with AutoBurn armed over one pointer payload carrying BurnKey
// "slot-7" and a fetch returning a transient 503 -- the exact miss the E2 retry
// queue exists for:
//
//	burns=[slot-7]  stored=0  delivered=0
//
// The on-chain slot was erased and no message was ever stored. The sender's copy
// was gone and the recipient's did not yet exist, so the act of receiving
// destroyed the delivery. A body store is a remote node; a body whose pointer
// was burned before the fetch cannot be recovered from the pointer.
//
// WHAT CHANGED. The flag is stripped before the watcher sees it and re-applied
// only after `Deliver` returns at least one stored message. An empty result
// ("not our payload") burns nothing -- a mailbox must never erase mail it did
// not accept -- and a failed fetch leaves the slot intact so the next poll
// retries, which is the same best-effort contract `chain.Watch` documents, moved
// to the point where it becomes true.
//
// NEGATIVE CONTROL
// ----------------
// The overlay control below re-runs the guard against the pinned pre-fix blob
// with only mailbox.go replaced, and requires it to fail BY VALUE on the guard's
// own assertion. A build error proves nothing about behaviour.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/longmsg"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/whisper"
)

// burnPreFixBlob is HEAD:internal/mailbox/mailbox.go BEFORE this fix. A control
// read off HEAD would become the fix it controls once committed.
const burnPreFixBlob = "90c53d96fae397c282bd4deb33e926ad3fd43f64"

// burnOrderGuardName is the arm the overlay control re-runs by name.
const burnOrderGuardName = "TestABurnedSlotMustFollowTheDelivery"

// burnOrderGuardMessage is the guard's own assertion text. The control requires
// this string in the pre-fix output, so a build or setup failure cannot be
// mistaken for the defect.
const burnOrderGuardMessage = "the on-chain slot was erased although no message was delivered"

// burnOrderChain serves ONE pointer payload carrying a BurnKey, exactly the
// shape an EVM/Solana mailbox slot has before it is erased.
type burnOrderChain struct {
	mu     sync.Mutex
	served bool
	burns  []string
	inc    chain.Incoming
}

func (b *burnOrderChain) Name() string                                { return "burn-order" }
func (b *burnOrderChain) Address(ctx context.Context) (string, error) { return "me", nil }
func (b *burnOrderChain) Height(ctx context.Context) (uint64, error)  { return 1, nil }
func (b *burnOrderChain) PostPayload(context.Context, string, chain.Payload, uint64) (chain.PostResult, error) {
	return chain.PostResult{}, nil
}

func (b *burnOrderChain) ListIncoming(ctx context.Context, min uint64) ([]chain.Incoming, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.served {
		return nil, nil
	}
	b.served = true
	return []chain.Incoming{b.inc}, nil
}

func (b *burnOrderChain) Burn(ctx context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.burns = append(b.burns, key)
	return nil
}

func (b *burnOrderChain) burnedKeys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.burns))
	copy(out, b.burns)
	return out
}

// burnOrderMailbox opens a mailbox and builds a pointer payload whose body lives
// only on an in-memory transport under the caller's control, so a fetch can be
// made to fail on purpose.
func burnOrderMailbox(t *testing.T) (*Mailbox, *longmsg.Pointer, chain.Payload) {
	t.Helper()
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	sender, err := longmsg.NewEndpoint(store.NewMemStore())
	if err != nil {
		t.Fatalf("sender endpoint: %v", err)
	}
	ptr, err := sender.SendBody(m.PublicKey(), []byte("a body the fetch may not reach"), time.Hour)
	if err != nil {
		t.Fatalf("send body: %v", err)
	}
	payload, err := whisper.CanonicalCodec{}.EncodePointer(ptr.EphemeralPub, ptr.CID)
	if err != nil {
		t.Fatalf("encode pointer: %v", err)
	}
	return m, ptr, payload
}

// THE GUARD. AutoBurn armed, the body fetch fails, and the on-chain slot must
// still be there so the next poll can retry.
func TestABurnedSlotMustFollowTheDelivery(t *testing.T) {
	m, _, payload := burnOrderMailbox(t)
	c := &burnOrderChain{inc: chain.Incoming{
		TxID: "tx-burn-order", Sender: "alice", TopoHeight: 42,
		Payload: payload, BurnKey: "slot-7",
	}}
	// The body store is a remote node and it is briefly down: the exact miss the
	// E2 retry queue exists for.
	fetch := func(ctx context.Context, cid [32]byte) ([]byte, error) {
		return nil, errors.New("store: 503 transient")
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
		t.Fatalf("%s: burns=%v. The body was never fetched, so the slot is the "+
			"only remaining copy and erasing it destroys the delivery.",
			burnOrderGuardMessage, burns)
	}
}

// The other half: when the message IS delivered, the slot must be erased exactly
// once. Without this arm the guard above would pass for a path that never burns
// at all, which is the opposite defect.
func TestADeliveredMessageIsBurnedExactlyOnce(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "delivered, then composted")
	inc := pointerIncoming(t, ptr, "tx-burn-ok")
	inc.BurnKey = "slot-9"
	c := &burnOrderChain{inc: inc}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond, AutoBurn: true},
		transport.Fetch, nil, errc)
	<-ctx.Done()

	if stored, _ := m.Count(); stored != 1 {
		t.Fatalf("stored = %d, want 1; this arm needs a SUCCESSFUL delivery", stored)
	}
	burns := c.burnedKeys()
	if len(burns) != 1 || burns[0] != "slot-9" {
		t.Fatalf("burned = %v, want [slot-9]; a delivered message must compost the "+
			"on-chain copy exactly once", burns)
	}
}

// A payload that is not ours is not consumed by us, so it must not be erased.
// A mailbox that burns another mailbox's slot destroys mail it never held.
func TestAPayloadThatIsNotOursIsNotBurned(t *testing.T) {
	m := openMailbox(t)
	c := &burnOrderChain{inc: chain.Incoming{
		TxID: "tx-not-ours", Sender: "carol", TopoHeight: 7,
		Payload: chain.Payload("this is not a spore payload at all"),
		BurnKey: "slot-somebody-else",
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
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
		t.Fatalf("a payload this mailbox refused was still burned: burns=%v. The "+
			"slot belongs to whoever CAN read it.", burns)
	}
}

// AutoBurn off is the documented default and must never burn.
func TestAutoBurnOffBurnsNothing(t *testing.T) {
	m := openMailbox(t)
	ptr, transport := senderToMailbox(t, m, "not composted on request")
	inc := pointerIncoming(t, ptr, "tx-no-burn")
	inc.BurnKey = "slot-keep"
	c := &burnOrderChain{inc: inc}

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	errc := make(chan error, 8)
	go m.RunScanner(ctx, c, whisper.CanonicalCodec{},
		chain.WatchOpts{Interval: 10 * time.Millisecond, AutoBurn: false},
		transport.Fetch, nil, errc)
	<-ctx.Done()

	if stored, _ := m.Count(); stored != 1 {
		t.Fatalf("stored = %d, want 1", stored)
	}
	if burns := c.burnedKeys(); len(burns) != 0 {
		t.Fatalf("AutoBurn was off and the slot was still erased: burns=%v", burns)
	}
}

// NEGATIVE CONTROL: the pinned pre-fix tree must fail the guard above BY VALUE.
//
// Only mailbox.go is replaced, so the package still compiles (RunScanner's
// signature did not change) and the failure can only come from the burn ORDER.
func TestThePreFixTreeBurnsBeforeItDelivers(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "-p", burnPreFixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", burnPreFixBlob, err)
	}
	source := string(out)
	if !strings.Contains(source, "func (m *Mailbox) RunScanner(") {
		t.Fatalf("the pinned blob does not carry RunScanner; the pin is aimed at the "+
			"wrong artifact. blob=%s", burnPreFixBlob)
	}
	if strings.Contains(source, "wantBurn := opts.AutoBurn") {
		t.Fatalf("the pinned blob already defers the burn, so it cannot be a negative "+
			"control. blob=%s", burnPreFixBlob)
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
		"-run", "^"+burnOrderGuardName+"$", "-overlay", overlayPath, "-count=1")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, runErr := cmd.CombinedOutput()
	text := string(got)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the guard measures "+
			"nothing. blob=%s output=%s", burnPreFixBlob, text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "cannot find") {
		t.Fatalf("the pre-fix tree did not compile, so nothing was measured. "+
			"output=%s", text)
	}
	if !strings.Contains(text, burnOrderGuardMessage) {
		t.Fatalf("the pre-fix tree failed, but not on the guard's assertion -- this "+
			"control measured a setup failure instead of the defect. want %q in "+
			"output=%s", burnOrderGuardMessage, text)
	}
}
