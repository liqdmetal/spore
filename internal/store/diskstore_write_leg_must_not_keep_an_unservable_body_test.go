package store

// A DURABLE WRITE LEG THAT KEEPS A BODY IT CAN NEVER SERVE IS THE SAME LIE ON
// THE OTHER SIDE OF THE DOOR, AND IT LEAVES THE ORPHAN ON DISK.
//
// `MemStore.Put` was repaired on 2026-12-22 to refuse a body that does not hash
// to the address it is offered under, and that commit records this hole in as
// many words:
//
//	"DiskStore.Put is DELIBERATELY NOT CHANGED in this commit: it has the
//	identical hole, it took six further fixtures red, and the two legs are
//	separate fixes. Fixing one and claiming both is the shape this repository
//	keeps paying for."
//
// This is the second leg.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O at HEAD 78a378e, through the real
// Put/Get pair over a real temp dir:
//
//	Put(cid, lie, zero)     -> err=<nil>        (the store said yes)
//	files on disk after     -> 2                (.body and .exp)
//	Get(cid)                -> ErrBodyMismatch  (never fetchable)
//
// WHY THE DURABLE LEG COSTS MORE THAN THE EPHEMERAL ONE. This is the substrate
// behind `spore daemon`, the mailbox, the relay and peerstore, and the orphan it
// leaves is on disk. An unservable `MemStore` entry dies with the process; this
// one is reaped only when its TTL happens to pass -- and NOT AT ALL when the
// deadline was zero, because a `.exp` holding "0" is the never-expires
// sentinel. So an untrusted sender's mis-addressed Put is a permanent-retention
// failure in the store whose entire purpose is bounded retention.
//
// THREE COSTS, the same three the read leg names, plus the disk one:
//
//  1. RETENTION. The body occupies its full size for ever, unfetchable.
//  2. THE ACKNOWLEDGEMENT IS THE PRODUCT DEFECT. The pusher is told the store
//     accepted it; the sender learns nothing until the recipient's fetch fails,
//     which is after the send looked successful.
//  3. IT MISATTRIBUTES THE FAULT. The read leg answers `ErrBodyMismatch`,
//     whose own text says the store SERVED bytes that do not hash -- so a
//     caller's own mis-addressing is reported as a lying substrate. The two
//     want opposite remedies, which is why the refusal here is
//     `ErrPutBodyMismatch` and not the same word.
//
// The control is by value: it executes the pinned pre-fix blob through
// `go test -overlay` and requires the old code to ACCEPT the misaddressed body
// and leave the orphan behind, so the guards below are proven to measure the
// repair rather than a coincidence -- and an overlay that quietly stopped
// taking effect fails here instead of passing silently.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// preFixDiskWriteLegBlob is internal/store/diskstore.go at HEAD 78a378e: the
// read leg re-derives the address, the write leg refuses nothing. A literal
// blob sha, never `HEAD:path` or `HEAD~1` -- both re-resolve as commits land,
// and a control that drifts onto a repaired tree measures nothing.
const preFixDiskWriteLegBlob = "abb82866bc819117f38e7b4b23582a9f2ce2d909"

// diskGuardName is the guard the by-value control re-runs against the blob.
const diskGuardName = "TestDiskStoreRefusesAMisaddressedBody"

// --- guards: each fails BY VALUE on the pre-fix tree ----------------------

func TestDiskStoreRefusesAMisaddressedBody(t *testing.T) {
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lie := []byte("a body stored under an address it does not hash to")
	wrong := crypto.CID([]byte("some other body entirely"))
	if crypto.CID(lie) == wrong {
		t.Fatal("instrument: the two bodies hash the same, so this measures nothing")
	}

	perr := s.Put(wrong, lie, time.Time{})
	if perr == nil {
		t.Fatalf("DiskStore.Put accepted a body that does not hash to the address "+
			"it was offered under, and the store will never serve it: %q filed as %x",
			lie, wrong[:8])
	}
	if !errors.Is(perr, ErrPutBodyMismatch) {
		t.Fatalf("refused with %v, which is not ErrPutBodyMismatch; a caller cannot "+
			"tell its own mis-addressing from a lying store", perr)
	}
	// And it must not be the READ leg's word: the two causes want opposite
	// remedies and `store.go` defines them apart for exactly that reason.
	if errors.Is(perr, ErrBodyMismatch) {
		t.Fatalf("the write-leg refusal also matches ErrBodyMismatch, so the two "+
			"causes are one word again and the remedies collapse: %v", perr)
	}
}

func TestDiskStoreRefusedPutLeavesNothingOnDisk(t *testing.T) {
	dir := t.TempDir()
	s, err := NewDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	lie := []byte("bytes nobody can fetch")
	wrong := crypto.CID([]byte("an address belonging to something else"))
	if err := s.Put(wrong, lie, time.Time{}); err == nil {
		t.Fatal("instrument: Put did not refuse, so this arm measures nothing")
	}

	// THE DISK IS THE POINT. An ephemeral store's mistake dies with the
	// process; this one is a file under a never-expires sentinel.
	ents, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("cannot read the store dir: %v", rerr)
	}
	kept := make([]string, 0, len(ents))
	for _, e := range ents {
		kept = append(kept, e.Name())
	}
	if len(kept) != 0 {
		t.Fatalf("the refused body left %d file(s) on disk: %v. A refusal that "+
			"files the bytes anyway is not a refusal, and with a zero deadline the "+
			"`.exp` \"0\" sentinel means nothing will ever reap them.", len(kept), kept)
	}

	// The address must stay EMPTY, not merely unreadable, so a later honest Put
	// at this address can still succeed.
	if _, gerr := s.Get(wrong); !errors.Is(gerr, ErrNotFound) {
		t.Fatalf("Get on the refused address gave %v, want ErrNotFound", gerr)
	}
	if err := s.Put(wrong, lie, time.Time{}); err == nil {
		t.Fatal("instrument: the second Put was accepted, so this arm measured a " +
			"store that never refused")
	}
	honest := []byte("an honest body")
	hcid := crypto.CID(honest)
	if err := s.Put(hcid, honest, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("an honestly addressed body was refused after a rejected one: %v", err)
	}
	got, gerr := s.Get(hcid)
	if gerr != nil || !bytes.Equal(got, honest) {
		t.Fatalf("honest round-trip after a refusal: got %q, %v", got, gerr)
	}
}

func TestAnHonestlyAddressedBodyIsStillStoredOnDisk(t *testing.T) {
	// The control that stops a fix which simply refuses everything: the whole
	// point of the write leg is to accept addresses that are true.
	s, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("a body at the address it hashes to")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("an honestly addressed body was refused: %v", err)
	}
	got, err := s.Get(cid)
	if err != nil {
		t.Fatalf("an honestly addressed body could not be read back: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

func TestTheDiskWriteLegRefusalIsCheckedBeforeAnyFileExists(t *testing.T) {
	// Ordering, not just outcome: a body that can never be served has no reason
	// to touch the filesystem, and the `.exp`-before-`.body` ordering below is
	// load-bearing for the crash story. If the address check ran after the
	// temp files were created, a crash between them would leave the very
	// dangling record the ordering exists to prevent.
	dir := t.TempDir()
	s, err := NewDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	lie := []byte("refused on the address alone")
	wrong := crypto.CID([]byte("not this address"))
	if err := s.Put(wrong, lie, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("instrument: Put did not refuse")
	}
	ents, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 0 {
		names := make([]string, 0, len(ents))
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("the address refusal ran after files were created: %v", names)
	}
}

// --- negative control: by VALUE, executing the pinned pre-fix blob -------

// TestControlThePinnedPreFixDiskWriteLegKeptTheBody re-runs the guard against
// the pre-fix source itself, through `go test -overlay`.
//
// By value, not by text: asserting the blob lacks a symbol would only prove the
// edit landed. This executes the old code and requires it to ACCEPT the
// misaddressed body, so the guards above are proven to be measuring the repair
// rather than a coincidence, and an overlay that quietly stopped taking effect
// fails here instead of passing silently.
func TestControlThePinnedPreFixDiskWriteLegKeptTheBody(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a nested go test build")
	}
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("cannot locate the repository root: %v -- a control that cannot "+
			"find its subject measures nothing", err)
	}
	repo := string(bytes.TrimSpace(root))

	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob", preFixDiskWriteLegBlob).Output()
	if err != nil {
		t.Fatalf("cannot read the pinned pre-fix blob %s: %v -- a control that "+
			"cannot load its subject measures nothing", preFixDiskWriteLegBlob, err)
	}
	// The blob must really be the PRE-fix write leg: it carries the read leg's
	// sentinel and no mention of the write-leg one.
	if !bytes.Contains(blob, []byte("ErrBodyMismatch")) {
		t.Fatalf("the pinned blob %s does not carry the read-leg check, so it "+
			"predates the commit this one follows and is not the tree this control "+
			"is about", preFixDiskWriteLegBlob)
	}
	if bytes.Contains(blob, []byte("ErrPutBodyMismatch")) {
		t.Fatalf("the pinned blob already carries ErrPutBodyMismatch, so it is not " +
			"pre-fix and this control measures nothing")
	}

	tmp := t.TempDir()
	oldFile := filepath.Join(tmp, "diskstore_prefix.go")
	if err := os.WriteFile(oldFile, blob, 0o600); err != nil {
		t.Fatalf("cannot stage the pinned blob: %v", err)
	}
	overlayPath := filepath.Join(tmp, "overlay.json")
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {
			filepath.Join(repo, "internal", "store", "diskstore.go"): oldFile,
		},
	})
	if err != nil {
		t.Fatalf("cannot build the overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("cannot write the overlay: %v", err)
	}

	// The nested run must use the OLD diskstore.go and the NEW test file, and
	// only the guard under test -- a whole-package run would be dominated by
	// arms this control says nothing about.
	cmd := exec.Command("go", "test", "-overlay", overlayPath,
		"-run", "^"+diskGuardName+"$", "-count=1", "./internal/store/")
	cmd.Dir = repo
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	// The pre-fix tree must FAIL this guard. A pass here means the overlay
	// never took effect, and then every "green after the fix" claim in this
	// file is unfounded.
	if runErr == nil {
		t.Fatalf("the pinned pre-fix blob PASSED the guard, so the overlay did "+
			"not take effect and this control measures nothing:\n%s", text)
	}
	// ...and it must fail for the MEASURED reason: the store said yes.
	if !strings.Contains(text, "accepted a body that does not hash") {
		t.Fatalf("the pre-fix blob failed, but not because it accepted a "+
			"misaddressed body -- so the arm is failing for some other cause and "+
			"proves nothing about the write leg:\n%s", text)
	}
}
