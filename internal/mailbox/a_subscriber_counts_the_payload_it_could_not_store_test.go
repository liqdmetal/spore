package mailbox

// A SUBSCRIBER'S COUNTS LEAVE OUT THE ONE OUTCOME THAT MATTERS MOST.
//
// `Subscription.handle` has three exits and only two of them are counted:
//
//	out, err := s.mbox.deliverOutcome(...)
//	if err != nil {
//	        s.report(ctx, ...)   // <-- counted NOWHERE
//	        return
//	}
//	if !out.accepted {
//	        return                 // not ours: correctly uncounted
//	}
//	s.accepted++
//
// So a payload the subscriber TOOK OFF THE QUEUE and then failed to store --
// the log is unwritable, the disk is full, the delivery key is missing -- is
// counted as neither accepted nor dropped. MEASURED on the pre-fix tree: the
// hub reports Delivered=1 for it while the subscription reports 0 and 0, and
// `accepted + dropped` is then SHORT of the payloads handed to that queue with
// no field stating the shortfall.
//
// That is this repository's standing defect wearing an arithmetic disguise: a
// reader who adds the two counters gets a number that does not describe the
// population it claims to.

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/liqdmetal/spore/internal/chain"
)

// subFor builds a Subscription over a real mailbox, with no hub (autoBurn is
// off, so `handle` never reaches one) and no error channel (report is a no-op).
func subFor(t *testing.T) (*Subscription, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	s := &Subscription{mbox: m, codec: canonicalCodec()}
	return s, dir
}

// breakTheLog makes the mailbox's message log unwritable by replacing the file
// with a DIRECTORY of the same name, so every further append fails.
//
// RemoveAll rather than Remove: the log is opened LAZILY, so on a freshly
// opened mailbox `messages.log` does not exist yet and a bare Remove fails with
// ENOENT -- measured, and it made the first cut of this pin die in its own
// fixture rather than on its subject.
func breakTheLog(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, "messages.log")
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("clear messages.log: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir messages.log: %v", err)
	}
	// PREMISE: the break is real, not presumed. An append to this path must
	// fail before the arm below leans on it, or the arm measures nothing.
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.Close()
		t.Fatalf("messages.log is still writable after being replaced by a directory")
	}
}

func textPayload(t *testing.T, txID, body string) chain.Incoming {
	t.Helper()
	p, err := canonicalCodec().EncodeText(body)
	if err != nil {
		t.Fatalf("EncodeText: %v", err)
	}
	return chain.Incoming{TxID: txID, Payload: p, TopoHeight: 7}
}

// failedCount reads the subscription's failure counter, and it reads it through
// reflect ON PURPOSE: this pin must compile and RUN against the pre-fix tree so
// the arm below can fail there. A control that dies of a build error measured
// nothing.
func failedCount(s *Subscription) (n int, present bool) {
	f := reflect.ValueOf(s).Elem().FieldByName("failed")
	if !f.IsValid() {
		return 0, false
	}
	return int(f.Int()), true
}

// counts reads the subscription's counters through reflect for the same reason:
// `Counts()` returns two values before this change and three after, so a direct
// call would make this file uncompilable on one of the two trees.
func counts(s *Subscription) (accepted, dropped int) {
	m := reflect.ValueOf(s).MethodByName("Counts")
	if !m.IsValid() {
		// No Counts method at all: call the fields directly.
		v := reflect.ValueOf(s).Elem()
		return int(v.FieldByName("accepted").Int()),
			int(v.FieldByName("dropped").Int())
	}
	out := m.Call(nil)
	return int(out[0].Int()), int(out[1].Int())
}

// TestASubscriberCountsThePayloadItFailedToStore is the arm the defect fails.
func TestASubscriberCountsThePayloadItFailedToStore(t *testing.T) {
	ctx := context.Background()

	// A. THE HEALTHY CASE, so the arm below is a difference and not a constant.
	ok, okDir := subFor(t)
	ok.handle(ctx, textPayload(t, "tx-ok", "hello"))
	accepted, dropped := counts(ok)
	if accepted != 1 || dropped != 0 {
		t.Fatalf("healthy delivery: accepted=%d dropped=%d, want 1/0", accepted, dropped)
	}
	if n, present := failedCount(ok); present && n != 0 {
		t.Fatalf("healthy delivery counted as failed: failed=%d", n)
	}
	_ = okDir

	// B. THE STORE FAILS. The payload left the queue, so it is neither "not
	// ours" nor "dropped for backlog" -- it is a third thing.
	bad, badDir := subFor(t)
	breakTheLog(t, badDir)
	bad.handle(ctx, textPayload(t, "tx-bad", "hello"))

	accepted, dropped = counts(bad)
	if accepted != 0 || dropped != 0 {
		t.Fatalf("a payload that failed to store was counted among the deliveries: "+
			"accepted=%d dropped=%d, want 0/0", accepted, dropped)
	}
	n, present := failedCount(bad)
	if !present {
		t.Fatalf("a payload the subscriber fetched and could not store is counted "+
			"NOWHERE: accepted=0 dropped=0 and there is no failure counter, so "+
			"accepted+dropped (=%d) is short of the payloads this subscription "+
			"took off its queue and no field states the shortfall",
			accepted+dropped)
	}
	if n != 1 {
		t.Fatalf("failure counter = %d after one failed store, want 1", n)
	}

	// C. THE RECONCILIATION the two counters cannot do. Both payloads were
	// handed to a queue; the healthy one and the failed one must be accounted
	// for separately rather than one of them vanishing.
	total := accepted + dropped + n
	if total != 1 {
		t.Fatalf("the failing subscription accounts for %d of the 1 payload it "+
			"took off its queue", total)
	}
}

// TestARepostCountsAsAnAcceptedPayloadNotANewMessage pins the MEANING of
// `accepted`, which the failure counter above must not disturb: it counts
// payloads the mailbox accepted, and a re-post of a body already held is
// accepted while storing nothing new.
func TestARepostCountsAsAnAcceptedPayloadNotANewMessage(t *testing.T) {
	ctx := context.Background()
	s, _ := subFor(t)
	inc := textPayload(t, "tx-same", "hello")
	s.handle(ctx, inc)
	s.handle(ctx, inc)
	accepted, dropped := counts(s)
	if accepted != 2 || dropped != 0 {
		t.Fatalf("a re-post of a held body: accepted=%d dropped=%d, want 2/0 "+
			"(accepted counts payloads, not newly stored messages)", accepted, dropped)
	}
	if n, present := failedCount(s); present && n != 0 {
		t.Fatalf("a re-post was counted as a failure: failed=%d", n)
	}
}
