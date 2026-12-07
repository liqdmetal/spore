package store

// A BODY HELD IN MEMORY IS STILL A BODY SOMEONE HANDS YOU.
//
// MemStore was the LAST read leg in this package that verified nothing. Every
// sibling re-derives the address on read: diskstore.go (`crypto.CID(raw) !=
// cid` -> ErrBodyMismatch), httpstore.go (`sha256.Sum256(body)`), ipfsstore.go,
// irohstore.go and multistore.go. MemStore copied the bytes out and returned
// them.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O through the real Put/Get pair:
//
//	Put(wrong, lie, zero)      -> nil
//	Get(wrong)                 -> lie, nil
//	crypto.CID(lie) != wrong   -> true
//
// WHY THE OLD RECORD'S REASON WAS WRONG. The arm that used to live here
// (TestMemStoreStillServesAMisaddressedBody) left this open on the argument
// that "the bytes never leave the process, so a mismatch there means a caller
// mis-addressed its own Put rather than that a substrate lied". Measured 3-for-3
// the other way: MemStore is not a test scaffold. cmd/spore/main.go builds one
// for the session endpoint (:320) and two more daemon paths (:912, :1096),
// e2cmd.go:1210, relaycmd.go:101 and cmd/liveevmsend/main.go:63 all do, and
// internal/relay documents it as a supported backend. Those are the surfaces a
// remote peer's bytes arrive on, so a mismatch there is a lie told by a peer.
//
// WHAT THIS FILE DOES NOT CLAIM. It does not close the WRITE leg: MemStore.Put
// still accepts a body under an address it does not hash to, exactly as
// DiskStore.Put does. The two legs are separate fixes, and pretending the fix
// covers both is the shape this repository keeps paying for.

import (
	"bytes"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// preFixMemStoreBlob is internal/store/memstore.go before the read-leg check.
// A literal blob sha, never `HEAD:path` or `HEAD~1`: both re-resolve as commits
// land, and a control that drifts onto a repaired tree measures nothing.
const preFixMemStoreBlob = "fb6fd2b443edd20f9925ffd67a6e2660c31b31d2"

// --- guard: RED on the pre-fix tree ---------------------------------------

// plantMisaddressed puts a body into a MemStore under an address it does NOT
// hash to, BYPASSING Put.
//
// IT MUST BYPASS Put NOW. `MemStore.Put` began REFUSING a misaddressed body, so
// a fixture that planted its lie through the public write path would be refused
// before it ever reached the read leg -- the arm would die of a write-leg
// refusal and measure nothing about reading. The state these arms need is not
// "a caller asked for this" but "these bytes are in the store under the wrong
// address", which is exactly what a corrupted or substituted object looks like,
// and a direct write is the only way left to construct it.
//
// MEASURED 2026-12-22: before this helper, five arms across this package went
// red the moment Put started refusing -- not a regression but the fixtures'
// subject disappearing. Repairing them to plant directly keeps every assertion
// below unchanged; relaxing them would have hidden the read leg behind the
// write leg's new refusal.
func plantMisaddressed(t *testing.T, s *MemStore, cid [32]byte, body []byte,
	deadline time.Time) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[cid] = entry{body: append([]byte(nil), body...), deadline: deadline}
}

func TestMemStoreGetRefusesABodyThatDoesNotHashToItsAddress(t *testing.T) {
	s := NewMemStore()
	lie := []byte("a body stored under an address it does not hash to")
	wrong := crypto.CID([]byte("some other body entirely"))
	plantMisaddressed(t, s, wrong, lie, time.Time{})

	got, err := s.Get(wrong)
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("MemStore served a body that does not hash to the requested "+
			"address (err=%v, got=%q). The caller's next move is to DECRYPT "+
			"whatever it was handed, and a peer supplies these bytes on the "+
			"session and relay paths.", err, got)
	}
	// A refusal that hands back the body it refused is not a refusal.
	if got != nil {
		t.Fatalf("the refusal returned %q: refused bytes must not reach the "+
			"caller", got)
	}
}

func TestMemStoreGetStillServesAHonestlyAddressedBody(t *testing.T) {
	s := NewMemStore()
	body := []byte("a body at the address it hashes to")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(cid)
	if err != nil {
		t.Fatalf("an honestly addressed body was refused: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

// TestMemStoreExpiryOutranksTheHashCheck pins the ORDER, so a corrupted body
// whose deadline has passed still reads as EXPIRED rather than as a mismatch.
// The two want opposite remedies -- wait versus distrust the substrate -- and a
// hash check placed first would relabel every expired entry as a tampered one.
func TestMemStoreExpiryOutranksTheHashCheck(t *testing.T) {
	s := NewMemStore()
	lie := []byte("expired and misaddressed")
	wrong := crypto.CID([]byte("something else"))
	plantMisaddressed(t, s, wrong, lie, time.Now().Add(-time.Minute))
	if _, err := s.Get(wrong); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired for an expired misaddressed entry, got %v: "+
			"the expiry check must run before the hash check, or every expired "+
			"record reads as tampering", err)
	}
}

// --- negative control: by value, on the pinned pre-fix blob ---------------

func TestControlThePreFixMemStoreServedTheLie(t *testing.T) {
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("cannot locate the repository root: %v -- a control that "+
			"cannot find its subject measures nothing", err)
	}
	dir := string(bytes.TrimSpace(root))

	out, err := exec.Command("git", "cat-file", "blob", preFixMemStoreBlob).Output()
	if err != nil {
		t.Fatalf("cannot read the pinned pre-fix blob %s: %v -- a control that "+
			"cannot load its subject measures nothing", preFixMemStoreBlob, err)
	}
	if bytes.Contains(out, []byte("ErrBodyMismatch")) {
		t.Fatalf("the pinned pre-fix blob already carries ErrBodyMismatch, so "+
			"it is not the pre-fix tree this pin is about (cwd=%s)", dir)
	}
	// The pre-fix read leg is recognisable by what it does NOT do: it returns a
	// copy of the stored bytes with no hash comparison anywhere.
	if !bytes.Contains(out, []byte("return append([]byte(nil), e.body...), nil")) {
		t.Fatalf("the pinned pre-fix blob does not end Get with the bare copy "+
			"return this pin describes (cwd=%s)", dir)
	}
}
