package store

// A WRITE LEG THAT KEEPS A BODY IT CAN NEVER SERVE IS THE READ LEG'S LIE ON THE
// OTHER SIDE OF THE DOOR.
//
// `MemStore.Put` stored whatever it was handed under whatever address it was
// given, and returned nil. The read leg was repaired on 2026-12-22 to re-derive
// the address and refuse a mismatch, and that commit's own docstring records the
// remaining hole in as many words: "It does not close the WRITE leg: MemStore.Put
// still accepts a body under an address it does not hash to, exactly as
// DiskStore.Put does."
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O at HEAD 269c1e8, through the real
// Put/Get pair:
//
//	Put(wrong, lie, zero)      -> nil        (the store said yes)
//	Len()                      -> 1          (and kept it)
//	crypto.CID(lie) != wrong   -> true       (it can never be served)
//	Get(wrong)                 -> ErrBodyMismatch
//
// WHY THIS IS NOT MERELY TIDY. Three costs, and the third is the one that
// mattered here:
//
//  1. RETENTION. The body occupies its full size until its deadline -- for ever
//     with no deadline -- while being unfetchable. This store exists to make
//     retention bounded AND honest, so an entry that can never be served is dead
//     weight that Reap only removes when its TTL happens to pass.
//  2. THE ACKNOWLEDGEMENT IS THE PRODUCT DEFECT. The pusher is told the store
//     accepted the body. A sender whose ciphertext was filed under someone
//     else's address learns nothing until the recipient's fetch fails, which is
//     after the send looked successful.
//  3. IT MISATTRIBUTES THE FAULT. The read leg answers ErrBodyMismatch, whose own
//     sentinel text says the store "SERVED body does not hash to the requested
//     cid" -- so a caller's own mis-addressing is reported as a lying substrate.
//     The two want opposite remedies: change the caller, versus distrust the
//     store. That is why the refusal here is ErrPutBodyMismatch and not the
//     same word.
//
// MEASURED BLAST RADIUS, so the scope is stated rather than implied: making this
// an error took five arms in this package red -- two read-leg pins, two store
// fixtures using synthetic addresses, and one corrupt-at-rest pin -- and every
// one of them was planting a misaddressed body THROUGH Put. They are repaired to
// plant directly (plantMisaddressed), not relaxed; their assertions are
// unchanged. DiskStore.Put is DELIBERATELY NOT CHANGED in this commit: it has
// the identical hole, it took six further fixtures red, and the two legs are
// separate fixes. Fixing one and claiming both is the shape this repository
// keeps paying for.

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

// preFixWriteLegBlob is internal/store/memstore.go at HEAD 269c1e8: the read leg
// re-derives the address, the write leg refuses nothing. A literal blob sha,
// never `HEAD:path` or `HEAD~1` -- both re-resolve as commits land, and a control
// that drifts onto a repaired tree measures nothing.
const preFixWriteLegBlob = "aee92f2caf8585d925d3108c7501c4cab89424d3"

// guardName is the guard the by-value control re-runs against the pinned blob.
const guardName = "TestAMisaddressedBodyIsRefusedByTheWriteLeg"

// --- guards: each fails BY VALUE on the pre-fix tree -----------------------

func TestAMisaddressedBodyIsRefusedByTheWriteLeg(t *testing.T) {
	s := NewMemStore()
	lie := []byte("a body stored under an address it does not hash to")
	wrong := crypto.CID([]byte("some other body entirely"))
	if crypto.CID(lie) == wrong {
		t.Fatal("instrument: the two bodies hash the same, so this measures nothing")
	}

	err := s.Put(wrong, lie, time.Time{})
	if err == nil {
		t.Fatalf("Put accepted a body that does not hash to the address it was "+
			"offered under, and the store will never serve it: %q filed as %x",
			lie, wrong[:8])
	}
	if !errors.Is(err, ErrPutBodyMismatch) {
		t.Fatalf("refused with %v, which is not ErrPutBodyMismatch; a caller "+
			"cannot tell its own mis-addressing from a lying store", err)
	}
}

func TestARefusedPutLeavesNothingBehind(t *testing.T) {
	s := NewMemStore()
	lie := []byte("bytes nobody can fetch")
	wrong := crypto.CID([]byte("an address belonging to something else"))
	if err := s.Put(wrong, lie, time.Time{}); err == nil {
		t.Fatal("instrument: Put did not refuse, so this arm measures nothing")
	}
	if n := s.Len(); n != 0 {
		t.Fatalf("the refused body was still kept: Len() = %d, want 0. A "+
			"refusal that stores the body anyway is not a refusal, and the "+
			"entry can never be served", n)
	}
	// The address must stay EMPTY, not merely unsized: a later honest Put at
	// this address has to be able to succeed.
	if _, err := s.Get(wrong); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on the refused address gave %v, want ErrNotFound", err)
	}
}

func TestAnHonestlyAddressedBodyIsStillStored(t *testing.T) {
	// The control that stops a fix which simply refuses everything.
	s := NewMemStore()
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

func TestTheWriteLegRefusalIsNotTheReadLegRefusal(t *testing.T) {
	// Two sentinels, two remedies. If the write leg answered ErrBodyMismatch, an
	// operator whose own code mis-addressed a Put would be sent hunting a lying
	// substrate, and the read leg's own docstring would be describing the wrong
	// party.
	s := NewMemStore()
	lie := []byte("mismatched")
	wrong := crypto.CID([]byte("elsewhere"))
	err := s.Put(wrong, lie, time.Time{})
	if err == nil {
		t.Fatal("instrument: Put did not refuse")
	}
	if errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("the write-leg refusal also matches ErrBodyMismatch, so the two "+
			"causes are one word again and the remedies collapse: %v", err)
	}
	// And the read leg still answers its own sentinel for a body planted
	// underneath it: neither fix may mask the other.
	plantMisaddressed(t, s, wrong, lie, time.Time{})
	if _, gerr := s.Get(wrong); !errors.Is(gerr, ErrBodyMismatch) {
		t.Fatalf("the read leg stopped answering ErrBodyMismatch (%v), so this "+
			"fix covered the wrong door", gerr)
	}
}

// --- negative control: by VALUE, executing the pinned pre-fix blob ---------

// TestControlThePinnedPreFixWriteLegKeptTheBody re-runs the guard against the
// pre-fix source itself, through `go test -overlay`.
//
// By value, not by text: asserting that the blob lacks a symbol would only prove
// the edit landed. This executes the old code and requires it to ACCEPT the
// misaddressed body, so the guard above is proven to be measuring the repair
// rather than a coincidence, and an overlay that quietly stopped taking effect
// fails here instead of passing silently.
func TestControlThePinnedPreFixWriteLegKeptTheBody(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a nested go test build")
	}
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("cannot locate the repository root: %v -- a control that cannot "+
			"find its subject measures nothing", err)
	}
	repo := string(bytes.TrimSpace(root))

	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob", preFixWriteLegBlob).Output()
	if err != nil {
		t.Fatalf("cannot read the pinned pre-fix blob %s: %v -- a control that "+
			"cannot load its subject measures nothing", preFixWriteLegBlob, err)
	}
	// The blob must really be the PRE-fix write leg: it still carries the read
	// leg's check and has no mention of the write-leg sentinel.
	if !bytes.Contains(blob, []byte("ErrBodyMismatch")) {
		t.Fatalf("the pinned blob %s does not carry the read-leg check, so it "+
			"predates the commit this one follows and is not the tree this "+
			"control is about", preFixWriteLegBlob)
	}
	if bytes.Contains(blob, []byte("ErrPutBodyMismatch")) {
		t.Fatalf("the pinned blob already carries ErrPutBodyMismatch, so it is "+
			"not pre-fix and this control measures nothing")
	}

	tmp := t.TempDir()
	oldFile := filepath.Join(tmp, "memstore_prefix.go")
	if err := os.WriteFile(oldFile, blob, 0o600); err != nil {
		t.Fatalf("cannot stage the pinned blob: %v", err)
	}
	overlayPath := filepath.Join(tmp, "overlay.json")
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {
			filepath.Join(repo, "internal", "store", "memstore.go"): oldFile,
		},
	})
	if err != nil {
		t.Fatalf("cannot build the overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("cannot write the overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^"+guardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = repo
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the guard PASSED against the pinned pre-fix blob, so it does "+
			"not measure the write-leg repair at all. Overlay output:\n%s", text)
	}
	// The nested build must fail because the OLD CODE ACCEPTED the body, not
	// because the overlay broke the build -- a control that dies of a compile
	// error measured nothing.
	if !strings.Contains(text, "accepted a body that does not hash") {
		t.Fatalf("the nested run failed, but not on the guard's own assertion, "+
			"so it is not measuring the defect: \n%s", text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "[build failed]") {
		t.Fatalf("the overlay build failed, so the control measured a compile "+
			"error rather than behaviour: \n%s", text)
	}
}
