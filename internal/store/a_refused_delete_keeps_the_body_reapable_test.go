package store

// A DELETE THAT CANNOT REMOVE THE BODY MUST NOT DESTROY THE RECORD THAT MAKES
// THE BODY REAPABLE.
//
// This is the delete half of ROADMAP-PRODUCTION.md bar 1 ("an attacker who can
// reach your network cannot read, delete, or spend") meeting P0-5 ("the
// 'messages rot' claim must be true"). The two failures are not independent: a
// delete that reports success it did not achieve, and a retention record
// destroyed anyway, together turn a bounded body into ciphertext that is served
// for ever and that no reaper can ever find.
//
// MEASURED 2026-12-15 on DESKTOP-V52NF2O at HEAD e8b7c86, through the real
// DiskStore, with the .body removal REFUSED two different ways:
//
//   (a) an open handle held across the call. On Windows os.Open omits
//       FILE_SHARE_DELETE, which is exactly what an antivirus scan, a backup
//       agent or a concurrent reader produces.
//   (b) a non-empty directory occupying the .body path -- the portable stand-in,
//       refused by os.Remove on Windows AND on POSIX. The control below uses
//       this one so it reproduces on either platform; (a) is what it stands in
//       for.
//
// Measured through the real store, both ways, before the fix:
//
//   Delete(cid)           -> nil          (claimed SUCCESS)
//   .body still on disk   -> TRUE         (nothing was removed)
//   .exp still present    -> FALSE        (the marker WAS removed)
//   Get(cid)              -> the body     (still served, now with no deadline)
//   Orphans()             -> 1            (the state this store documents)
//   Reap(+48h)            -> 0 removed    (can never find it again)
//
// The last two lines are the defect. diskstore.go's own layout comment names the
// consequence: "deadlineFor reads a missing .exp as 'no deadline = never
// expires', so that body can never be reaped again. That is silent permanent
// retention of ciphertext -- the exact failure this store exists to prevent."
// Reap's own loop already refuses to drop a marker until the payload is gone,
// citing the same Windows-CI incident; Delete was the leg that had not been
// measured, and it removed both markers through an `rm` closure that swallowed
// every error with a comment promising "caller sees the primary error below" --
// with no primary error below, because the body's own removal went through that
// same closure.
//
// WHY THE MARKERS MATTER MORE THAN THE RETURN VALUE. Returning an error is the
// smaller half. A caller that ignores the error (relay.go and the mailbox HTTP
// leg both do, deliberately -- a public network cannot be made to forget) would
// still be correct IF the body stayed discoverable by Reap, because the TTL the
// sender asked for is still in force and the next pass removes it. Destroying
// the marker is what converts a refused delete into immortality, so the arms
// below assert the marker's survival FIRST and the error second.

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

// preFixDeleteBlob is internal/store/diskstore.go at HEAD e8b7c86: Delete
// removes the body and both markers under an error-swallowing closure. A
// literal blob sha, never `HEAD:path` or `HEAD~1` -- both re-resolve as commits
// land, and a control that drifts onto a repaired tree measures nothing.
const preFixDeleteBlob = "9ab3f02962d6fc7e99fd8e772bd0ae0c019f8c23"

// deleteGuardName is the guard the by-value control re-runs against that blob.
const deleteGuardName = "TestARefusedDeleteKeepsTheBodyReapable"

// stageUnremovableBody plants a real body and then makes its .body path
// unremovable, returning the cid and the two retention-record paths.
//
// The refusal is a NON-EMPTY DIRECTORY in the .body slot: os.Remove refuses it
// on Windows ("The directory is not empty") and on POSIX (ENOTEMPTY), so the arm
// does not depend on the platform's open-file semantics. It is an artifact, not
// a normal state -- which is the point: every way a delete gets refused is an
// artifact of something else holding or replacing the file.
func stageUnremovableBody(t *testing.T, s *DiskStore, dir string) (cid [32]byte, bodyPath, expPath string) {
	t.Helper()
	body := []byte("ciphertext the operator asked to have erased")
	cid = crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	bodyPath = filepath.Join(dir, cidHex(cid)+".body")
	expPath = filepath.Join(dir, cidHex(cid)+".exp")
	if _, err := os.Stat(expPath); err != nil {
		t.Fatalf("instrument: Put wrote no .exp, so this arm cannot observe a "+
			"marker being destroyed: %v", err)
	}
	// Replace the body with a non-empty directory so the removal is refused.
	if err := os.Remove(bodyPath); err != nil {
		t.Fatalf("instrument: cannot clear the body to stage the refusal: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(bodyPath, "held"), 0o700); err != nil {
		t.Fatalf("instrument: cannot stage the refusal: %v", err)
	}
	return cid, bodyPath, expPath
}

// cidHex is this file's own hex encoding, so the arms do not lean on a helper
// that another test file in the package may rename.
func cidHex(cid [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range cid {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}

// --- the guard: fails BY VALUE on the pre-fix tree --------------------------

func TestARefusedDeleteKeepsTheBodyReapable(t *testing.T) {
	t.Run("retention record survives so a reap can retry", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewDiskStore(dir)
		if err != nil {
			t.Fatalf("NewDiskStore: %v", err)
		}
		cid, bodyPath, expPath := stageUnremovableBody(t, s, dir)

		_ = s.Delete(cid)

		// THE PRIMARY PROPERTY. Without the marker the body is invisible to
		// Reap (it discovers candidates by globbing *.exp) for ever.
		if _, err := os.Stat(expPath); err != nil {
			t.Fatalf("the refused delete destroyed the retention record anyway "+
				"(%v). Reap discovers bodies by globbing *.exp, and deadlineFor "+
				"reads a missing .exp as 'never expires', so the body at %s is now "+
				"served for ever and no pass can ever remove it -- the exact "+
				"silent permanent retention diskstore.go's layout comment says "+
				"this store exists to prevent", err, bodyPath)
		}
	})

	t.Run("the refusal is reported and is not absence", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewDiskStore(dir)
		if err != nil {
			t.Fatalf("NewDiskStore: %v", err)
		}
		cid, _, _ := stageUnremovableBody(t, s, dir)

		err = s.Delete(cid)
		if err == nil {
			t.Fatal("Delete returned nil over a body it did not remove, so the " +
				"caller is told an erase happened that did not")
		}
		// ErrNotFound would mean "there was nothing to delete", which sends a
		// caller the opposite remedy: do not retry, the object is gone. The
		// body is still there and still served.
		if errors.Is(err, ErrNotFound) {
			t.Fatalf("the refused delete reported ErrNotFound, which tells a "+
				"caller the body is gone when it is still on disk and still "+
				"served: %v", err)
		}
		if !strings.Contains(err.Error(), "not deleted") {
			t.Fatalf("the refusal does not say the body was not deleted: %q", err)
		}
	})

	t.Run("the body is still served, which is why the marker mattered", func(t *testing.T) {
		dir := t.TempDir()
		s, err := NewDiskStore(dir)
		if err != nil {
			t.Fatalf("NewDiskStore: %v", err)
		}
		cid, bodyPath, _ := stageUnremovableBody(t, s, dir)

		_ = s.Delete(cid)
		// Clear the staged refusal: the file is back to being a readable body.
		if err := os.RemoveAll(bodyPath); err != nil {
			t.Fatalf("instrument: %v", err)
		}
		body := []byte("ciphertext the operator asked to have erased")
		if err := os.WriteFile(bodyPath, body, 0o600); err != nil {
			t.Fatalf("instrument: %v", err)
		}

		got, gerr := s.Get(cid)
		if gerr != nil || !bytes.Equal(got, body) {
			t.Fatalf("instrument: expected the body to still be servable after "+
				"a refused delete, got err=%v len=%d", gerr, len(got))
		}
		// And now the retention record still governs it, so a reap past the
		// deadline actually reclaims it.
		if n := s.Reap(time.Now().Add(72 * time.Hour)); n != 1 {
			t.Fatalf("a body whose delete was refused and whose deadline has "+
				"passed was not reclaimed by Reap (removed=%d). The TTL the "+
				"sender set is the operator's fallback when a delete is refused; "+
				"if the marker is gone that fallback is gone too", n)
		}
		if _, gerr := s.Get(cid); !errors.Is(gerr, ErrNotFound) && !errors.Is(gerr, ErrExpired) {
			t.Fatalf("the body survived its own reap: %v", gerr)
		}
	})
}

// --- positive control: an ordinary delete must still work -------------------

func TestAnOrdinaryDeleteStillRemovesEverything(t *testing.T) {
	dir := t.TempDir()
	s, err := NewDiskStore(dir)
	if err != nil {
		t.Fatalf("NewDiskStore: %v", err)
	}
	body := []byte("a body that deletes cleanly")
	cid := crypto.CID(body)
	if err := s.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Delete(cid); err != nil {
		t.Fatalf("a delete over an ordinary body must succeed, got %v", err)
	}
	for _, suffix := range []string{".body", ".exp", ".expms"} {
		p := filepath.Join(dir, cidHex(cid)+suffix)
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s survived a successful delete, so the fix refuses work "+
				"it should do", suffix)
		}
	}
	if _, gerr := s.Get(cid); !errors.Is(gerr, ErrNotFound) {
		t.Fatalf("a deleted body is still servable: %v", gerr)
	}
	// A second delete is absence, not a fault: the caller asked for a state
	// that already holds.
	if err := s.Delete(cid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting an absent body must be ErrNotFound, got %v", err)
	}
}

// --- negative control: by VALUE, executing the pinned pre-fix blob ----------

// TestControlThePinnedPreFixDeleteDestroyedTheMarker re-runs the guard against
// the pre-fix source itself, through `go test -overlay`.
//
// By value, not by text: asserting that the blob lacks a symbol would only prove
// the edit landed. This executes the old code and requires it to DESTROY the
// retention record and claim success, so the guard above is proven to measure
// the repair rather than a coincidence -- and an overlay that quietly stopped
// taking effect fails here instead of passing silently.
func TestControlThePinnedPreFixDeleteDestroyedTheMarker(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a nested go test build")
	}
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("cannot locate the repository root: %v -- a control that "+
			"cannot find its subject measures nothing", err)
	}
	repo := string(bytes.TrimSpace(root))

	blob, err := exec.Command("git", "-C", repo, "cat-file", "blob", preFixDeleteBlob).Output()
	if err != nil {
		t.Fatalf("cannot read the pinned pre-fix blob %s: %v -- a control that "+
			"cannot load its subject measures nothing", preFixDeleteBlob, err)
	}
	// The blob must really be the PRE-fix delete leg: it must still carry the
	// error-swallowing closure and must not carry the repair's own sentence.
	if !bytes.Contains(blob, []byte("best-effort; caller sees the primary error below")) {
		t.Fatalf("the pinned blob %s does not carry the error-swallowing closure, "+
			"so it is not the tree this control is about", preFixDeleteBlob)
	}
	if bytes.Contains(blob, []byte("was not deleted")) {
		t.Fatalf("the pinned blob already carries the repair's refusal, so it is "+
			"not pre-fix and this control measures nothing")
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

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^"+deleteGuardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = repo
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the guard PASSED against the pinned pre-fix blob, so it does "+
			"not measure the delete-leg repair at all. Overlay output:\n%s", text)
	}
	// The nested build must fail because the OLD CODE destroyed the marker, not
	// because the overlay broke the build -- a control that dies of a compile
	// error measured nothing.
	if !strings.Contains(text, "destroyed the retention record") {
		t.Fatalf("the nested run failed, but not on the guard's own assertion, "+
			"so it is not measuring the defect:\n%s", text)
	}
	if strings.Contains(text, "build failed") || strings.Contains(text, "[build failed]") {
		t.Fatalf("the overlay build failed, so the control measured a compile "+
			"error rather than behaviour:\n%s", text)
	}
}
