// Corruption was reported with the ABSENCE sentinel, so every caller took the
// branch that means "stop asking".
//
// THE DEFECT
// ----------
// `MultiStore.Get` iterates its substrates, hash-checks each body it is handed,
// and skips a substrate whose bytes do not match the CID — correct, because
// reading from public infrastructure means assuming some of it lies. When NO
// substrate produced a valid body it built a sentence that says corruption and
// then wrapped the sentinel that means absence:
//
//	return nil, fmt.Errorf("store: no substrate returned a valid body; %d
//	    served CONTENT THAT DID NOT MATCH THE CID [%s]: %w",
//	    len(corrupted), strings.Join(corrupted, " "), ErrNotFound)
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O at bc291474 by driving the real
// `MultiStore.Get` over two substrates that both serve bytes which do not hash
// to the requested CID:
//
//	err.Error()                      "store: no substrate returned a valid
//	                                 body; 2 served CONTENT THAT DID NOT MATCH
//	                                 THE CID [a b]: store: not found"
//	errors.Is(err, ErrNotFound)      true
//	errors.Is(err, ErrBodyMismatch)  false
//
// THE CONSEQUENCE IS NOT COSMETIC. The branches are opposite, and three callers
// switch on the sentinel:
//
//	cmd/spore/mailboxcmd.go:610        ErrNotFound is treated as DEFINITIVE and
//	                                   the peer fallback is skipped -- "stop,
//	                                   don't mask with local state"
//	internal/peerstore/sporepeer.go:289 the same, in the peer fetch path
//	internal/peerstore/server.go:188   answers a peer "404 not found", a claim
//	                                   about EXISTENCE, for a body that exists
//	                                   and is CORRUPT
//
// A caller told "not found" concludes the body does not exist and stops. The
// truthful fact — the bytes arrived and they are the wrong bytes — is the one
// fact that says a retry against another substrate is owed.
//
// THE GUARD THAT SHOULD HAVE CAUGHT IT PINNED IT.
// `TestAllSubstratesLyingIsReportedAsCorruption` carries the comment "not as
// 'not found'" and asserted `errors.Is(err, ErrNotFound)`. Its NAME states the
// intent; its assertion encoded the defect. It ran green for the whole life of
// the bug, which is why this class keeps paying: an arm can encode the defect it
// describes.
//
// WHAT IS CLAIMED, AND WHAT IS NOT
// --------------------------------
// Only the sentinel changes. The substrate names and the "DID NOT MATCH"
// wording are KEPT, because an operator still needs to know WHICH mirrors are
// serving garbage — the fix adds no new claim about the world and removes none.
// `store.go` already defines `ErrBodyMismatch` for exactly this shape: "the
// bytes arrived, and they are the wrong bytes".
//
// The other two branches are pinned too, so a later edit cannot move a
// DIFFERENT population onto the new sentinel: an expired-only read must stay
// ErrExpired, and a read where every substrate honestly says not-found must stay
// ErrNotFound.
//
// THE BY-VALUE CONTROL runs these guards against the pinned pre-fix blob through
// `go test -overlay`, where the first must FAIL. Without it a green suite here
// would prove only that the assertions agree with the tree that contains them.

package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	// preFixMultiStoreSHA is internal/store/multistore.go BEFORE this change, a
	// literal BLOB id. Never a revision expression: `HEAD~1:path` drifts with
	// every later commit and the control must measure the same bytes forever.
	preFixMultiStoreSHA = "bc29147498a7daa7853d5d2f287b39afa924fa94"

	// corruptionGuardName is the arm the control re-runs under overlay. It must
	// FAIL on the pinned tree.
	corruptionGuardName = "TestCorruptionIsNotReportedAsAbsence"

	// corruptionSentenceMarker is wording the pre-fix tree ALREADY carries and
	// the fixed tree keeps. A control that hashed the exact error string would
	// pin prose; this asserts the diagnosis survived the sentinel change.
	corruptionSentenceMarker = "DID NOT MATCH THE CID"
)

// lyingStore serves a fixed body that does not hash to anything asked of it.
type lyingStore struct{ name string }

func (s *lyingStore) Put([32]byte, []byte, time.Time) error { return nil }
func (s *lyingStore) Delete([32]byte) error                 { return nil }
func (s *lyingStore) Reap(time.Time) int                    { return 0 }
func (s *lyingStore) Len() int                              { return 0 }
func (s *lyingStore) Get([32]byte) ([]byte, error) {
	return []byte("this is not the body you asked for"), nil
}

// honestMissStore honestly does not hold anything.
type honestMissStore struct{}

func (s *honestMissStore) Put([32]byte, []byte, time.Time) error { return nil }
func (s *honestMissStore) Delete([32]byte) error                 { return nil }
func (s *honestMissStore) Reap(time.Time) int                    { return 0 }
func (s *honestMissStore) Len() int                              { return 0 }
func (s *honestMissStore) Get([32]byte) ([]byte, error)          { return nil, ErrNotFound }

// expiredStore holds the CID but says it has expired.
type expiredStore struct{}

func (s *expiredStore) Put([32]byte, []byte, time.Time) error { return nil }
func (s *expiredStore) Delete([32]byte) error                 { return nil }
func (s *expiredStore) Reap(time.Time) int                    { return 0 }
func (s *expiredStore) Len() int                              { return 0 }
func (s *expiredStore) Get([32]byte) ([]byte, error)          { return nil, ErrExpired }

// --------------------------------------------------------------------------
// Guards. The first must FAIL on the pinned pre-fix tree.
// --------------------------------------------------------------------------

func TestCorruptionIsNotReportedAsAbsence(t *testing.T) {
	// PREMISE, asserted first: the fixture must actually reach the corruption
	// branch. If the lying bodies happened to hash correctly this arm would
	// measure the happy path and say nothing about the defect.
	cid := sha256.Sum256([]byte("the real body"))
	if got := sha256.Sum256([]byte("this is not the body you asked for")); got == cid {
		t.Fatal("the fixture body hashes to the requested CID, so no substrate " +
			"lies and this arm never reaches the corruption branch")
	}

	ms, err := NewMultiStore(
		Substrate{Name: "a", Store: &lyingStore{"a"}},
		Substrate{Name: "b", Store: &lyingStore{"b"}},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}

	_, gerr := ms.Get(cid)
	if gerr == nil {
		t.Fatal("a read where every substrate returned the WRONG BYTES succeeded")
	}
	if errors.Is(gerr, ErrNotFound) {
		t.Fatalf("corruption carries the ABSENCE sentinel, so a caller concludes "+
			"the body does not exist and stops asking: %v", gerr)
	}
	if !errors.Is(gerr, ErrBodyMismatch) {
		t.Fatalf("corruption must carry ErrBodyMismatch: %v", gerr)
	}
	// The diagnosis is NOT dropped by the sentinel fix: an operator still has
	// to learn which mirrors are serving garbage.
	if !strings.Contains(gerr.Error(), corruptionSentenceMarker) {
		t.Fatalf("the CID-mismatch diagnosis was lost: %v", gerr)
	}
	for _, name := range []string{"a", "b"} {
		if !strings.Contains(gerr.Error(), name) {
			t.Fatalf("the offending substrate %q is not named: %v", name, gerr)
		}
	}
}

func TestAnHonestMissStaysAbsence(t *testing.T) {
	// The fix must not push a genuinely-missing body onto the corruption
	// sentinel: "not here anywhere" and "every copy is garbage" want opposite
	// remedies, and this is the population that must keep the old word.
	ms, err := NewMultiStore(
		Substrate{Name: "a", Store: &honestMissStore{}},
		Substrate{Name: "b", Store: &honestMissStore{}},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	_, gerr := ms.Get(sha256.Sum256([]byte("nobody has this")))
	if !errors.Is(gerr, ErrNotFound) {
		t.Fatalf("an honest miss across every substrate must stay ErrNotFound: %v", gerr)
	}
	if errors.Is(gerr, ErrBodyMismatch) {
		t.Fatalf("an honest miss was reported as corruption: %v", gerr)
	}
}

func TestExpiryIsNotAbsenceAndNotCorruption(t *testing.T) {
	// The third branch. Expiry has its own remedy (re-publish) and must not be
	// swept onto either of the other two by a later edit.
	ms, err := NewMultiStore(Substrate{Name: "a", Store: &expiredStore{}})
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	_, gerr := ms.Get(sha256.Sum256([]byte("expired")))
	if !errors.Is(gerr, ErrExpired) {
		t.Fatalf("an expired body must stay ErrExpired: %v", gerr)
	}
	if errors.Is(gerr, ErrBodyMismatch) {
		t.Fatalf("expiry was reported as corruption: %v", gerr)
	}
}

func TestOneLiarAmongHonestSubstratesStillReads(t *testing.T) {
	// CONTROL ON THE FIX: skipping a liar must keep working. The first lire is
	// tried FIRST, so a fix that turned a corrupt substrate fatal would break
	// the read even though an honest copy exists.
	body := []byte("the real body")
	cid := sha256.Sum256(body)
	honest := newStub("honest")
	honest.bodies[cid] = body
	ms, err := NewMultiStore(
		Substrate{Name: "liar", Store: &lyingStore{"liar"}},
		Substrate{Name: "honest", Store: honest},
	)
	if err != nil {
		t.Fatalf("NewMultiStore: %v", err)
	}
	got, err := ms.Get(cid)
	if err != nil {
		t.Fatalf("a lying substrate blocked a read an honest one could serve: %v", err)
	}
	if sha256.Sum256(got) != cid {
		t.Fatal("MultiStore returned bytes that do not match the CID")
	}
}

// --------------------------------------------------------------------------
// NEGATIVE CONTROL, by value: the guard must fail on the pinned pre-fix tree.
// --------------------------------------------------------------------------

func TestTheCorruptionGuardFailsOnThePinnedPreFixTree(t *testing.T) {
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

	// By VALUE, from a literal blob id. A tree lookup (`<rev>:path`) would drift
	// with every commit; the control must measure the same bytes forever.
	preFix, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixMultiStoreSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixMultiStoreSHA, err)
	}
	// THE CONTROL'S SUBJECT MUST BE THE PRE-FIX TREE. If the pin ever names the
	// fixed file the control silently stops bounding anything.
	if strings.Contains(string(preFix), "ErrBodyMismatch") {
		t.Fatalf("the pinned blob %s already carries ErrBodyMismatch, so it is "+
			"not the pre-fix tree and this control measures nothing",
			preFixMultiStoreSHA[:12])
	}
	if !strings.Contains(string(preFix), corruptionSentenceMarker) {
		t.Fatalf("the pinned blob lacks the pre-fix sentence this defect shipped, "+
			"so it is not the same file: %s", preFixMultiStoreSHA[:12])
	}
	// And it must genuinely carry the defect: the absence sentinel on the
	// corruption branch.
	if !strings.Contains(string(preFix),
		`strings.Join(corrupted, " "), ErrNotFound)`) {
		t.Fatalf("the pinned blob does not wrap ErrNotFound on the corruption "+
			"branch, so the control proves nothing: %s", preFixMultiStoreSHA[:12])
	}

	work := t.TempDir()
	dest := filepath.Join(work, "multistore_pre.go")
	if err := os.WriteFile(dest, preFix, 0o600); err != nil {
		t.Fatalf("write pinned multistore.go: %v", err)
	}
	replace := map[string]string{
		filepath.Join(root, "internal", "store", "multistore.go"): dest,
	}
	blob, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, blob, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	// SELECT THIS ARM AND ONLY THIS ARM. A `-run` that matched nothing would
	// print "no tests to run", exit 0, and read as a pass over an assertion that
	// never executed -- the failure mode this repository has hit before.
	cmd := exec.Command("go", "test", "./internal/store/", "-count=1",
		"-run", "^"+corruptionGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	out := string(combined)

	if strings.Contains(out, "no tests to run") && runErr == nil {
		t.Fatalf("the overlay selected no test, so this control measured nothing:\n%s", out)
	}
	if runErr == nil {
		t.Fatalf("the corruption guard PASSED on the pinned pre-fix tree, so it "+
			"does not bound the defect it names:\n%s", out)
	}
	// A build failure is not a control either: it would go red for a reason
	// unrelated to the defect.
	for _, broken := range []string{"[build failed]", "cannot find package",
		"syntax error", "undefined:"} {
		if strings.Contains(out, broken) {
			t.Fatalf("the control died of a build problem (%q), so it measured "+
				"nothing:\n%s", broken, out)
		}
	}
	if !strings.Contains(out, "ABSENCE sentinel") {
		t.Fatalf("the guard failed for the wrong reason on the pre-fix tree; "+
			"expected the absence-sentinel assertion to bite:\n%s", out)
	}
}
