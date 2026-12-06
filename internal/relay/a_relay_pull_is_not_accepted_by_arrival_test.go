package relay

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// A 200 FROM THE RELAY HOP IS NOT PROOF THAT THESE ARE THE BYTES ASKED FOR.
//
// THE DEFECT, MEASURED 2026-12-22 on DESKTOP-V52NF2O before this fix.
//
// RelayStore.pull is the ACCEPTING leg of the relay read path: it read the hop's
// answer and returned it. It verified nothing, so whatever the hop said went
// back to the caller, whose next move is to decrypt it.
//
// Driven against a real HTTP server answering /relay/<cid> with a body that
// does not hash to the cid asked for:
//
//	Get(cid of "the body the sender committed to")
//	  -> err=<nil>, 27 bytes, "A COMPLETELY DIFFERENT BODY",
//	     hashes_to_requested_cid=false
//
// So a caller asking for one body was handed another with NO error at all.
//
// WHY THIS LEG MATTERS MORE THAN IT LOOKS. RelayStore's whole purpose is the
// anonymous sender: its writes take the relay hop because the pusher holds no
// mailbox token, and its reads fall back to that same hop for the window before
// a forward deletes the body. The anonymous sender -- the party who has no
// credential and therefore no other way to check anything -- was the one caller
// whose reads were unverified.
//
// T6 in ROADMAP-PRODUCTION.md is the bar: "a body is accepted only if
// sha256(body) == the CID the pointer references. No body is served because it
// looks like the right size or the relay said so." This function was the second
// clause. The same bar was already held on HTTPStore.Get (371e593), on
// ipfsstore.go, irohstore.go and multistore.go, and on the relay's OWN egress
// (verifyEgressBody). The hop verifying what it SERVED from its store proves
// nothing about what reached this client: a hostile hop, a corrupted held copy,
// or a concurrent forward leaving a stale body all arrive through this call.
//
// CHECKED HERE AND NOT ONLY AT THE HOP is therefore deliberate, and is the same
// reasoning HTTPStore.Get records: in this bar the server IS the untrusted
// party.
//
// WHAT THIS DOES NOT CLAIM. The cap behaviour is pinned alongside the hash
// rather than as the point: a body over the client's read cap is reported as
// store.ErrBodyTooLarge, never as ErrBodyMismatch, because a TRUNCATED answer
// and a CORRUPTED one both fail the hash test and want opposite remedies.

const (
	// The body the caller's cid actually addresses.
	committedBody = "the body the sender committed to"
	// What the hop answers with instead.
	impostorBody = "A COMPLETELY DIFFERENT BODY"
)

// impostorHop answers every /relay/<cid> with a body that is not the one the
// cid addresses, and records how many times it was asked.
type impostorHop struct {
	asked int
}

func (h *impostorHop) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/relay/") {
			http.NotFound(w, r)
			return
		}
		h.asked++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(impostorBody))
	})
}

func newImpostorRelayStore(t *testing.T, hop *impostorHop) (*RelayStore, [32]byte) {
	t.Helper()
	srv := httptest.NewServer(hop.Handler())
	t.Cleanup(srv.Close)
	// nil inner store: this is the anonymous sender's situation, and it forces
	// the read down the relay leg rather than the mailbox leg.
	rs, err := NewRelayStore(srv.URL, "https://mailbox.example.org/u/alice", nil)
	if err != nil {
		t.Fatalf("NewRelayStore: %v", err)
	}
	return rs, crypto.CID([]byte(committedBody))
}

// ---------------------------------------------------------------------------
// Premise: the fixture really is the shape claimed.
// ---------------------------------------------------------------------------

func TestPremiseTheImpostorBodyIsNotTheCommittedOne(t *testing.T) {
	committed := crypto.CID([]byte(committedBody))
	impostor := crypto.CID([]byte(impostorBody))
	if committed == impostor {
		t.Fatal("the two bodies share a cid, so this fixture cannot tell them apart")
	}
}

func TestPremiseTheLegIsReachedAndAnswers(t *testing.T) {
	hop := &impostorHop{}
	rs, _ := newImpostorRelayStore(t, hop)
	if _, err := rs.pull(t.Context(), crypto.CID([]byte(committedBody))); err != nil &&
		!errors.Is(err, store.ErrBodyMismatch) {
		t.Fatalf("pull failed for an unrelated reason (%v), so the hash arm measures nothing", err)
	}
	if hop.asked != 1 {
		t.Fatalf("the hop was asked %d times, want 1: the read never reached it", hop.asked)
	}
}

// ---------------------------------------------------------------------------
// The fix.
// ---------------------------------------------------------------------------

func TestARelayPullThatDoesNotHashIsRefused(t *testing.T) {
	hop := &impostorHop{}
	rs, cid := newImpostorRelayStore(t, hop)

	body, err := rs.Get(cid)
	if err == nil {
		t.Fatalf("Get returned %q with err=nil for a body that does not hash to "+
			"the cid asked for: the hop decided what the caller received", body)
	}
	if !errors.Is(err, store.ErrBodyMismatch) {
		t.Fatalf("refused with %v, want ErrBodyMismatch so a caller can tell a "+
			"substituted body from a missing one", err)
	}
	if body != nil {
		t.Fatalf("the wrong bytes (%q) came back beside the error; the caller's "+
			"next move is to decrypt whatever it is handed", body)
	}
}

func TestARelayPullThatHashesStillArrives(t *testing.T) {
	// The arm that proves the others are not vacuous: a fix that refused
	// everything would pass every guard above.
	honest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/relay/") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(committedBody))
	}))
	defer honest.Close()

	rs, err := NewRelayStore(honest.URL, "https://mailbox.example.org/u/alice", nil)
	if err != nil {
		t.Fatalf("NewRelayStore: %v", err)
	}
	body, err := rs.Get(crypto.CID([]byte(committedBody)))
	if err != nil {
		t.Fatalf("an honest hop was refused: %v", err)
	}
	if string(body) != committedBody {
		t.Fatalf("Get = %q, want %q", body, committedBody)
	}
}

func TestAnOverCapAnswerIsTooLargeNotAMismatch(t *testing.T) {
	// A TRUNCATED answer and a CORRUPTED one both fail the hash test and want
	// opposite remedies, so the count has to travel with the verdict. The old
	// reader stopped at maxBody+1 and hashed a cut body, which could not tell
	// the two apart at all.
	big := strings.Repeat("z", 65*1024)
	bigHop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer bigHop.Close()

	rs, err := NewRelayStore(bigHop.URL, "https://mailbox.example.org/u/alice", nil)
	if err != nil {
		t.Fatalf("NewRelayStore: %v", err)
	}
	_, err = rs.Get(crypto.CID([]byte(big)))
	if !errors.Is(err, store.ErrBodyTooLarge) {
		t.Fatalf("refused with %v, want ErrBodyTooLarge: a body over the read cap "+
			"is a cap problem, and reporting it as a hash mismatch sends the "+
			"operator to the wrong remedy", err)
	}
	if errors.Is(err, store.ErrBodyMismatch) {
		t.Fatalf("an over-cap answer was also reported as a mismatch: %v", err)
	}
}

// ---------------------------------------------------------------- control --

// preFixRelayStoreBlob is internal/relay/relaystore.go at the commit carrying
// the defect (HEAD 4b448cc). Pinned by BLOB, never HEAD, so committing this fix
// does not move the control onto the fixed tree.
const preFixRelayStoreBlob = "d84a0d0fb2ead700ca7493f85d11518945efed26"

// materializePreFixRelayStore writes the pinned blob into a temp dir and returns
// its path. The blob is NOT materialised inside the repo tree: this package
// would then contain two files declaring RelayStore.
func materializePreFixRelayStore(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "-p", preFixRelayStoreBlob).Output()
	if err != nil {
		t.Skipf("pre-fix blob %s unavailable: %v", preFixRelayStoreBlob, err)
	}
	path := filepath.Join(t.TempDir(), "relaystore_prefix.go")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write pre-fix blob: %v", err)
	}
	return path
}

func TestThePreFixPullAcceptedAnyBodyTheHopServed(t *testing.T) {
	src := materializePreFixRelayStore(t)

	// Assert what the pre-fix source ACTUALLY did, from the source itself: the
	// 200 arm read the hop's answer and returned it with no hash comparison.
	text := string(mustReadFile(t, src))
	if !strings.Contains(text, "return body, nil") {
		t.Fatal("the pre-fix blob has no 200 arm returning the hop's body; this " +
			"control is pinned to the wrong subject")
	}
	if strings.Contains(text, "ErrBodyMismatch") {
		t.Fatal("the pre-fix blob already named ErrBodyMismatch, so it cannot be " +
			"the blob that accepted a body by arrival")
	}

	// By value: run the pinned source's own pull logic is out of scope (it needs
	// the package), so the behavioural half is the measurement already recorded
	// above and the source half is asserted here. What must BITE is that the
	// fixed file no longer matches this shape.
	fixed := string(mustReadFile(t, filepath.Join("relaystore.go")))
	if !strings.Contains(fixed, "ErrBodyMismatch") {
		t.Fatal("the fixed relaystore.go does not compare the hash at all")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
