package mailbox

// A PAYLOAD THAT REACHED NO SUBSCRIBER WAS COUNTED AS DELIVERED.
//
// `HubStats` documents its own field: "Delivered is the number of payloads
// handed to at least one subscriber queue". `fanout` incremented it BEFORE the
// send loop, so its real meaning was "fanout was called" -- every payload
// counted, whether or not a single queue took it.
//
// MEASURED 2026-12-22 at 624842ed on DESKTOP-V52NF2O, two subscribers each with
// a queue of 1 and a wedged worker (so their queues are full and their workers
// blocked), then ONE further payload that both must refuse:
//
//	baseline:              delivered=2  dropped=0
//	after one more payload: deltaDelivered=1  deltaDropped=2  (subs=2)
//
// The payload reached NO queue and Delivered went up. Nothing counted the
// payloads that reached none, so `mailbox host`'s shutdown line
//
//	mailbox host: stopped (delivered=N dropped=M)
//
// reported a fan-out that handed payloads to nobody as deliveries, and the
// shortfall was recoverable only by noticing that M exceeded N and working out
// why. That is this repository's standing defect in the flattering direction: a
// counter whose name states a population it does not measure.
//
// THE TWO COUNTERS ARE NOT ONE COUNTER SCALED. With N subscribers a single
// unrouted payload contributes N to Dropped and 1 to Unrouted, so neither can
// be read as the other; Delivered+Unrouted is how many payloads fanout was
// handed, and Dropped is the sum of the refusals behind them.
//
// EVERY HubStats MEMBER IS READ THROUGH reflect.
//
// This is a compile requirement, not style. The negative control below runs
// `go test -overlay` with scanhub.go replaced by the pinned pre-fix blob, and
// `go test -overlay` compiles EVERY test file in this package against it. The
// pre-fix HubStats has no `Unrouted` field, so a pin that named it directly
// would make the control die with `unknown field Unrouted` -- and a control that
// dies of a BUILD error has measured nothing. That exact trap is recorded three
// times already in this package's retention pins.

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

// preFixScanHubSHA is the blob of internal/mailbox/scanhub.go before this fix,
// pinned as a LITERAL: `HEAD~1` moves under you, and a `sha:path` form stops
// resolving once that sha becomes unreachable.
const preFixScanHubSHA = "624842ed5e7abef1263a76abc04f5df5e36d4496"

// unroutedGuardName is the guard the overlay control re-runs by name.
const unroutedGuardName = "TestAPayloadNoSubscriberTookIsNotADelivery"

// hubStatsFields reads every HubStats member by name through reflect, so this
// file compiles against both the shipped and the pre-fix struct. A member the
// struct does not have reads as `ok=false` rather than panicking, because "this
// build has no such counter" is a fact the guards must be able to state.
func hubStatsFields(st HubStats) map[string]int {
	out := map[string]int{}
	v := reflect.ValueOf(st)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type.Kind() != reflect.Int {
			continue
		}
		out[f.Name] = int(v.Field(i).Int())
	}
	return out
}

func hubField(st HubStats, name string) (int, bool) {
	n, ok := hubStatsFields(st)[name]
	return n, ok
}

// wedgedHub builds a hub with `subs` subscribers whose queues hold `queueSize`
// payloads and whose workers are blocked for ever, so every later payload is
// refused by every one of them.
func wedgedHub(t *testing.T, subs, queueSize int) (*ScanHub, *hubChain, chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	fc := newHubChain()
	hub := NewScanHub(ctx, fc, chain.WatchOpts{Interval: 2 * time.Millisecond})
	t.Cleanup(hub.Close)

	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })

	for i := 0; i < subs; i++ {
		m, err := Open(t.TempDir(), nil)
		if err != nil {
			t.Fatalf("open mailbox %d: %v", i, err)
		}
		hub.Subscribe(ctx, m, canonicalCodec(), nil,
			func(Message) { <-stuck }, make(chan error, 512), false, queueSize)
	}
	// Let each worker start and pull its first payload, so the queue is empty
	// and about to fill rather than never having been touched.
	time.Sleep(80 * time.Millisecond)
	return hub, fc, stuck
}

func emitText(t *testing.T, fc *hubChain, text string, topo int64) {
	t.Helper()
	payload, err := canonicalCodec().EncodeText(text)
	if err != nil {
		t.Fatalf("encode %q: %v", text, err)
	}
	fc.emit <- chain.Incoming{TxID: text, Payload: payload, TopoHeight: topo}
}

// ------------------------------------------------------------------ guards ---

// TestAPayloadNoSubscriberTookIsNotADelivery is the guard. It measures the one
// thing HubStats.Delivered promises and did not do: a payload that reached no
// queue must not be counted as delivered.
func TestAPayloadNoSubscriberTookIsNotADelivery(t *testing.T) {
	const subs = 2
	hub, fc, _ := wedgedHub(t, subs, 1)

	// Fill each subscriber: one payload per subscriber is taken by its worker
	// (which then blocks), leaving the queue's single slot free; a second one
	// per subscriber fills the slot.
	for i := 0; i < subs*2; i++ {
		emitText(t, fc, "fill", int64(i+1))
		time.Sleep(50 * time.Millisecond)
	}
	before := hubStatsFields(hub.Stats())

	// ONE payload that every subscriber must refuse.
	emitText(t, fc, "nobody-takes-this", 99)
	time.Sleep(250 * time.Millisecond)
	after := hubStatsFields(hub.Stats())

	deliveredBefore := before["Delivered"]
	deliveredAfter := after["Delivered"]
	droppedBefore := before["Dropped"]
	droppedAfter := after["Dropped"]

	// The premise: every subscriber really did refuse it. Without this the arm
	// could pass by the payload simply arriving normally.
	if got := droppedAfter - droppedBefore; got < subs {
		t.Fatalf("premise failed: only %d of %d subscriber(s) refused the payload, "+
			"so it was not an unrouted payload at all (dropped %d -> %d)",
			got, subs, droppedBefore, droppedAfter)
	}

	if deliveredAfter != deliveredBefore {
		t.Fatalf("A PAYLOAD THAT REACHED NO QUEUE WAS COUNTED AS DELIVERED: "+
			"Delivered %d -> %d while all %d subscriber(s) refused it "+
			"(Dropped %d -> %d). HubStats.Delivered promises \"handed to at "+
			"least one subscriber queue\", so a fan-out that handed a payload "+
			"to nobody must not raise it",
			deliveredBefore, deliveredAfter, subs, droppedBefore, droppedAfter)
	}
}

// TestAnUnroutedPayloadIsCountedSeparately is the other half: the payload that
// reached nobody must appear SOMEWHERE, or the fix is a silent subtraction.
func TestAnUnroutedPayloadIsCountedSeparately(t *testing.T) {
	const subs = 2
	hub, fc, _ := wedgedHub(t, subs, 1)

	for i := 0; i < subs*2; i++ {
		emitText(t, fc, "fill", int64(i+1))
		time.Sleep(50 * time.Millisecond)
	}
	before := hubStatsFields(hub.Stats())

	emitText(t, fc, "nobody-takes-this", 99)
	time.Sleep(250 * time.Millisecond)
	after := hubStatsFields(hub.Stats())

	unroutedAfter, ok := after["Unrouted"]
	if !ok {
		t.Fatalf("HubStats carries no Unrouted counter, so a payload that "+
			"reached NO queue is counted nowhere: %v", after)
	}
	if got := unroutedAfter - before["Unrouted"]; got != 1 {
		t.Fatalf("one unrouted payload moved Unrouted by %d, want 1 "+
			"(before %d, after %d). Dropped moved by %d, which scales with "+
			"subscriber count and cannot stand in for this",
			got, before["Unrouted"], unroutedAfter,
			after["Dropped"]-before["Dropped"])
	}
}

// ----------------------------------------------------------------- controls ---

// TestAPayloadOneSubscriberTookIsStillADelivery is the control that keeps the
// fix honest: a real delivery must still count. A fix that simply stopped
// incrementing Delivered would pass the guard and be wrong.
func TestAPayloadOneSubscriberTookIsStillADelivery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fc := newHubChain()
	hub := NewScanHub(ctx, fc, chain.WatchOpts{Interval: 2 * time.Millisecond})
	defer hub.Close()

	// One healthy subscriber with room.
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan Message, 8)
	hub.Subscribe(ctx, m, canonicalCodec(), nil,
		func(msg Message) { got <- msg }, make(chan error, 8), false, 8)
	time.Sleep(80 * time.Millisecond)

	before := hubStatsFields(hub.Stats())
	emitText(t, fc, "someone-takes-this", 5)

	select {
	case msg := <-got:
		if msg.Text != "someone-takes-this" {
			t.Fatalf("subscriber got %q", msg.Text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the payload never reached the healthy subscriber")
	}
	time.Sleep(120 * time.Millisecond)
	after := hubStatsFields(hub.Stats())

	if got := after["Delivered"] - before["Delivered"]; got != 1 {
		t.Fatalf("a payload one subscriber RECEIVED moved Delivered by %d, want 1 "+
			"(before %d, after %d)", got, before["Delivered"], after["Delivered"])
	}
	if got := after["Unrouted"] - before["Unrouted"]; got != 0 {
		t.Fatalf("a payload that was received also counted as unrouted (%d)", got)
	}
}

// TestAPayloadWithNoSubscribersIsNotAnUnroutedDelivery keeps the third state
// separate. fanout returns before touching any counter when nobody is attached;
// that is "nothing was offered to anyone", which is neither a delivery nor a
// refusal, and inventing an unrouted count for it would make the two states
// indistinguishable at the exact moment an operator asks why nothing arrived.
func TestAPayloadWithNoSubscribersIsNotAnUnroutedDelivery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fc := newHubChain()
	hub := NewScanHub(ctx, fc, chain.WatchOpts{Interval: 2 * time.Millisecond})
	defer hub.Close()

	before := hubStatsFields(hub.Stats())
	emitText(t, fc, "nobody-attached", 1)
	time.Sleep(200 * time.Millisecond)
	after := hubStatsFields(hub.Stats())

	for _, name := range []string{"Delivered", "Unrouted", "Dropped"} {
		if after[name] != before[name] {
			t.Fatalf("%s moved %d -> %d with NO subscribers attached; a payload "+
				"offered to nobody is not a delivery and not a refusal",
				name, before[name], after[name])
		}
	}
}

// ------------------------------------------------ by-value negative control --

// TestThePreFixTreeCountedAnUnroutedPayloadAsDelivered overlays the pinned
// pre-fix scanhub.go and requires THE GUARD to fail on its own assertion.
func TestThePreFixTreeCountedAnUnroutedPayloadAsDelivered(t *testing.T) {
	if testing.Short() {
		t.Skip("the overlay control runs go test; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixScanHubSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixScanHubSHA, err)
	}
	source := string(out)

	// The pin must be aimed at the artifact it claims: the pre-fix fanout
	// incremented `delivered` before the send loop, and carried no unrouted
	// counter at all.
	if !strings.Contains(source, "h.delivered++\n") {
		t.Fatalf("the pinned blob does not carry the pre-fix delivered increment; "+
			"the pin is aimed at the wrong artifact. blob=%s", preFixScanHubSHA)
	}
	if strings.Contains(source, "unrouted") {
		t.Fatalf("the pinned blob already carries an unrouted counter, so it "+
			"cannot be a negative control. blob=%s", preFixScanHubSHA)
	}
	// And it must still increment BEFORE the loop, which is the defect itself.
	preIncr := strings.Index(source, "h.delivered++")
	sendLoop := strings.Index(source, "case s.queue <- inc:")
	if preIncr < 0 || sendLoop < 0 || preIncr > sendLoop {
		t.Fatalf("the pinned blob's delivered increment is not before the send "+
			"loop, so the defect this control documents has a different shape "+
			"there. blob=%s", preFixScanHubSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "scanhub.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix scanhub.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "scanhub.go"): replacement,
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
		"-run", "^"+unroutedGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	if !strings.Contains(text, "WAS COUNTED AS DELIVERED") {
		t.Fatalf("the control failed, but not on the guard's own assertion -- so "+
			"it measured a build error rather than the defect. output:\n%s", text)
	}
}
