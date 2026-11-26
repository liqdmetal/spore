package main

// THE ARRIVAL NOTIFICATION WAS A SECOND ON-DISK RECORD THAT OBEYED NO PRIVACY
// POLICY.
//
// `mailbox host` is the multi-user hosted listener and defaults -privacy to
// TRUE. Under it, mailbox.sanitize() replaces the retained TxID with an HMAC
// surrogate, because on EVM and Solana a txid resolves to its sender on any
// public explorer (measured, committed acab108). notifyBodyPut is wired onto
// the same handler and wrote the RAW path segment — the unfiltered chain txid —
// into <usersDir>/outbox/<user>.json and handed it to the configured provider.
//
// MEASURED 2026-12-03 at a6268b4 against the real notifyBodyPut with a provider
// that FAILS. The failing provider is load-bearing: with a no-op dispatcher the
// worker drains the event in a race and the file reads EMPTY, which is how the
// first probe of this run measured nothing while reporting "no leak".
//
//	{"TxID":"0xdeadbeefcafe1234...","Subject":"Spore private message pending",
//	 "Received":"2026-11-26T14:31:48.7069854-07:00"}
//
// while that same mailbox's own log held a surrogate. Blanking the label in one
// file and keeping the pointer in the file beside it is not the promise; it is
// the promise's shape — the exact sentence committed in acab108 for the log,
// applied to the artifact nobody had looked at.
//
// COMPILING ON BOTH TREES. notifyBodyPut gained a third parameter and
// Mailbox.NotifyOpaque is new, so a direct call to either is a COMPILE failure
// on the pre-fix tree — a missing symbol dressed as behaviour, which is not a
// control. reflect picks whatever arity/method the tree under test has, so the
// SAME assertion runs on both and the guard fails pre-fix for the right reason:
// the raw txid is in the file.
//
//	git -C C:/REPOS/spore archive a6268b4 | tar -x -C C:/testingtemp/spore-prefix-a6268b4
//	cp cmd/spore/notify_privacy_test.go C:/testingtemp/spore-prefix-a6268b4/cmd/spore/
//	cd C:/testingtemp/spore-prefix-a6268b4 && go test ./cmd/spore/ -run NotifyTest
//
// MEASURED on that pinned tree: 4 guards RED, 3 controls GREEN.
// On the fixed tree: 7/7 GREEN.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/mailbox"
	"github.com/liqdmetal/spore/internal/notify"
)

// A real EVM txid shape: this is what resolves to the sender on an explorer.
const notifyTestRawTxID = "0xdeadbeefcafe1234deadbeefcafe1234deadbeefcafe1234"

// notifyTestOpaque returns the mailbox's own policy function when the tree
// under test has one, and an IDENTITY fallback when it does not. The identity
// fallback IS the pre-fix behaviour (the raw txid went straight through), so
// the same arms run on both trees; on the pre-fix tree they fail because the
// raw txid is on disk, not because a name is missing.
func notifyTestOpaque(mb *mailbox.Mailbox) func(string) string {
	method := reflect.ValueOf(mb).MethodByName("NotifyOpaque")
	if !method.IsValid() {
		return func(txid string) string { return txid }
	}
	return func(txid string) string {
		out := method.Call([]reflect.Value{reflect.ValueOf(txid)})
		return out[0].String()
	}
}

// notifyTestDouble builds the hosted path: a mailbox, a queue whose provider
// always fails (so events RESIDE on disk), and the wrapped handler adapted to
// the arity this tree's notifyBodyPut actually has.
func notifyTestDouble(t *testing.T, privacy bool,
	opaque func(string) string) (http.Handler, string, *mailbox.Mailbox) {
	t.Helper()
	dir := t.TempDir()

	mb, err := mailbox.Open(filepath.Join(dir, "alice"), nil)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	mb.SetNoSenderLog(privacy)
	if opaque == nil {
		opaque = notifyTestOpaque(mb)
	}

	provider := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			// A 5xx keeps the event queued, which is the only state in which
			// it is readable on disk at all.
			w.WriteHeader(http.StatusInternalServerError)
		}))
	t.Cleanup(provider.Close)

	dispatcher, err := notify.New(notify.Options{
		WebhookURL: provider.URL, WebhookToken: "t"})
	if err != nil {
		t.Fatalf("notify dispatcher: %v", err)
	}

	qpath := filepath.Join(dir, "outbox", "alice.json")
	queue, err := notify.NewOutbox(qpath, dispatcher, time.Hour)
	if err != nil {
		t.Fatalf("outbox: %v", err)
	}
	t.Cleanup(func() { _ = queue.Close() })

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	fn := reflect.ValueOf(notifyBodyPut)
	args := []reflect.Value{reflect.ValueOf(inner), reflect.ValueOf(queue)}
	if fn.Type().NumIn() == 3 {
		args = append(args, reflect.ValueOf(opaque))
	}
	handler := fn.Call(args)[0].Interface().(http.Handler)
	return handler, qpath, mb
}

func notifyTestPut(t *testing.T, handler http.Handler, qpath, txid string) string {
	t.Helper()
	handler.ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPut, "/put/alice/"+txid, nil))
	time.Sleep(150 * time.Millisecond)
	raw, err := os.ReadFile(qpath)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read outbox: %v", err)
	}
	return string(raw)
}

// ------------------------------------------------------------------ GUARDS --

// TestNotifyTestPrivacyMailboxDoesNotQueueTheRawTxID is the load-bearing guard.
func TestNotifyTestPrivacyMailboxDoesNotQueueTheRawTxID(t *testing.T) {
	handler, qpath, _ := notifyTestDouble(t, true, nil)
	onDisk := notifyTestPut(t, handler, qpath, notifyTestRawTxID)
	if onDisk == "" {
		t.Fatal("no event was queued at all, so this arm proves nothing about " +
			"what it would have contained")
	}
	if strings.Contains(onDisk, notifyTestRawTxID) {
		t.Fatalf("the RAW chain txid reached the operator's outbox for a "+
			"privacy mailbox; on a public explorer that resolves to the sender "+
			"the log just withheld:\n%s", onDisk)
	}
}

// TestNotifyTestPrivacyNoteIsStillQueuedButOpaque proves the fix did not simply
// drop the alert: the mailbox must still be told, under its opaque surrogate.
func TestNotifyTestPrivacyNoteIsStillQueuedButOpaque(t *testing.T) {
	handler, qpath, mb := notifyTestDouble(t, true, nil)
	onDisk := notifyTestPut(t, handler, qpath, notifyTestRawTxID)
	if onDisk == "" {
		t.Fatal("the arrival notification was dropped entirely, not made opaque")
	}
	want := notifyTestOpaque(mb)(notifyTestRawTxID)
	if want == "" || want == notifyTestRawTxID {
		t.Fatalf("the privacy mailbox derived %q as its opaque id, which is "+
			"either nothing or the txid itself", want)
	}
	if !strings.Contains(onDisk, want) {
		t.Fatalf("the queued event does not carry the opaque identifier the "+
			"mailbox derived (%s):\n%s", want, onDisk)
	}
}

// TestNotifyTestRefusalSkipsRatherThanLeaking covers the error path: when no
// opaque id can be derived the alert must be skipped, never sent raw.
func TestNotifyTestRefusalSkipsRatherThanLeaking(t *testing.T) {
	handler, qpath, _ := notifyTestDouble(t, true,
		func(txid string) string { return "" })
	onDisk := notifyTestPut(t, handler, qpath, notifyTestRawTxID)
	if strings.Contains(onDisk, notifyTestRawTxID) {
		t.Fatalf("when no opaque id could be derived the raw txid was written "+
			"anyway — a promise that leaks on its error path:\n%s", onDisk)
	}
	if onDisk != "" {
		t.Fatalf("a refused notification still queued something:\n%s", onDisk)
	}
}

// TestNotifyTestLocalMailboxKeepsTheRawTxID is a CONTROL: with privacy off the
// raw txid is correct and must survive, or the fix breaks the local case.
func TestNotifyTestLocalMailboxKeepsTheRawTxID(t *testing.T) {
	handler, qpath, mb := notifyTestDouble(t, false, nil)
	onDisk := notifyTestPut(t, handler, qpath, notifyTestRawTxID)
	if !strings.Contains(onDisk, notifyTestRawTxID) {
		t.Fatalf("a LOCAL mailbox (privacy off) lost the raw txid from its own "+
			"notification; the mailbox derives %q:\n%s",
			notifyTestOpaque(mb)(notifyTestRawTxID), onDisk)
	}
}

// TestNotifyTestNonPutIsNotNotified is a CONTROL: only accepted body PUTs alert.
func TestNotifyTestNonPutIsNotNotified(t *testing.T) {
	handler, qpath, _ := notifyTestDouble(t, true, nil)
	handler.ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/inbox", nil))
	time.Sleep(120 * time.Millisecond)
	if raw, err := os.ReadFile(qpath); err == nil &&
		strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("a non-PUT request queued a notification:\n%s", raw)
	}
}

// TestNotifyTestHostedPathPassesTheMailboxPolicy is a STRUCTURAL guard naming
// the wiring the defect lived in: `mailbox host -privacy` (the default) must
// hand the notification path the mailbox's own policy, not the nil default.
func TestNotifyTestHostedPathPassesTheMailboxPolicy(t *testing.T) {
	source, err := os.ReadFile("mailboxhost.go")
	if err != nil {
		t.Fatalf("read mailboxhost.go: %v", err)
	}
	if !strings.Contains(string(source),
		"notifyBodyPut(handler, notifier, mb.NotifyOpaque)") {
		t.Fatalf("the hosted listener does not pass the mailbox's privacy " +
			"policy to the notification path, so a privacy mailbox still " +
			"queues raw txids")
	}
}

// TestNotifyTestOpaqueIsTheSamePredicateAsTheLog is a STRUCTURAL guard: the
// notified id must be derived the way the log's surrogate is, or dedupe and
// Get(real txid) break under privacy.
func TestNotifyTestOpaqueIsTheSamePredicateAsTheLog(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "internal", "mailbox",
		"mailbox.go"))
	if err != nil {
		t.Fatalf("read mailbox.go: %v", err)
	}
	body := string(source)
	if !strings.Contains(body, "func (m *Mailbox) NotifyOpaque(txid string) string") {
		t.Fatalf("Mailbox.NotifyOpaque is missing, so the notification path " +
			"cannot ask the mailbox what it may reveal")
	}
	if !strings.Contains(body, "return DeliveryKey(m.deliverySalt, txid)") {
		t.Fatalf("NotifyOpaque no longer derives its id through DeliveryKey " +
			"with the mailbox's own salt, so the notified id can differ from " +
			"the surrogate the log stores")
	}
}
