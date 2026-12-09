package store

// A SUBSTRATE THAT LIES WAS REFUSED *AND* MISCLASSIFIED, ON THE TWO BACKENDS THAT
// FETCH OVER A NETWORK.
//
// THE MEASURED DEFECT (2026-12-06, DESKTOP-V52NF2O, spore HEAD c8c29c1)
// -----------------------------------------------------------------------
// The T6 rule -- "a body is accepted only if sha256(body) == the CID the pointer
// references" -- already HELD on both of these stores: each re-derives the hash
// on its read leg and refuses the bytes. What neither did was say WHICH KIND of
// refusal it was.
//
//     ipfsstore.go  sha256(raw) != cid  -> fmt.Errorf("... INTEGRITY FAILURE ...")
//     irohstore.go  sha256(out) != cid  -> errors.New("... INTEGRITY FAILURE ...")
//
// Neither wrapped store.ErrBodyMismatch, the sentinel store.go defines for
// EXACTLY this fact ("the bytes arrived, and they are the wrong bytes"). So on
// those two substrates alone:
//
//     errors.Is(err, ErrBodyMismatch)   FALSE for a corrupted object
//
// while the same predicate was TRUE for DiskStore, HTTPStore, multiStore and the
// mailbox. One fact, two classifications, chosen by which backend was consulted.
//
// WHY THAT IS A BUG AND NOT PEDANTRY. The branches are OPPOSITE.
// internal/relay/relay.go:947 drops a body TERMINALLY on ErrBodyMismatch --
// because no number of retries makes bytes match -- and treats every other read
// error as transient. So a relay whose substrate was IPFS or Iroh would have
// retried a substitution until the burn deadline, holding bytes it could never
// deliver, while the identical corruption on disk was dropped on the first read.
// The egress check written specifically to catch a mismatched body is skipped
// entirely when the store refuses first.
//
// This is the repair MultiStore already received ("CORRUPTION IS NOT ABSENCE",
// internal/store/multistore.go), applied one layer down, where the bytes
// actually came from. The error TEXT is unchanged on purpose: an operator still
// needs to know WHICH mirror served garbage, and irohstore_locator_test.go pins
// the "INTEGRITY FAILURE" wording.
//
// THE ORDERING WAS THE SECOND DEFECT, and it was the sharper one. irohstore's
// `len(out) != entry.Size` branch used to fire BEFORE the digest comparison
// whenever the store knew the body, so a substituted body of a DIFFERENT LENGTH
// left through a bare `errors.New` that no caller switches on. On the worst
// path -- a receiver holding an index entry for a body it never stored itself --
// that made a substitution look TRANSIENT to internal/relay/relay.go:947, which
// drops ErrBodyMismatch terminally and retries everything else, so the relay
// would retry a lie to the burn deadline. CLOSED: the digest is now asked first,
// because it is the authoritative commitment, and the size comparison runs after
// it as a STALE-INDEX check with its own error kept intact.
//
// THE REMOTE-RECEIVER PATH IS THE SHARP ONE. With `known == false` -- a receiver
// fetching by portable locator, which is the documented "SHA-256 stays
// authoritative even if the provider lies" case -- the size check is skipped
// entirely, so the digest comparison is the ONLY integrity guard there is. That
// was the one path where a substitution and a timeout were indistinguishable.
//
// NEGATIVE CONTROLS, BY VALUE. Each control overlays the store's PINNED pre-fix
// blob (never `HEAD:`, which becomes the fix the moment this commits) and
// re-runs the guard by name, requiring it to FAIL on its own assertion and NOT
// on a build error. The blobs are asserted to LACK ErrBodyMismatch before being
// trusted, so neither control can pass because the fixture was already fixed.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// Pinned pre-fix blobs. Literal ids, never a revision expression: `HEAD~1` moves
// and `HEAD:` becomes the fixed file the moment this commits.
const (
	preFixIPFSSentinelBlob = "c187073ab80f13d33f553db3391b2f4189d9912d"
	preFixIrohSentinelBlob = "77c6f2d6e983e497b8f3c8b19fe898b8da4d3d00"
	// The tree at e335959. It ALREADY wraps ErrBodyMismatch -- it is not the
	// pre-sentinel blob above -- but it still compares len(out) against the
	// index BEFORE it hashes. A control for the ordering fix has to overlay
	// THIS state, because a blob lacking the sentinel would fail the new arm
	// for the old reason and prove nothing about the order.
	preFixIrohOrderingBlob = "4e1fdc422d38db9cac49841f8f5d61b001c1fd8f"
	ipfsMismatchGuardName  = "TestAnIPFSNodeThatServesWrongBytesIsMismatch"
	irohMismatchGuardName  = "TestAnIrohSidecarThatServesWrongBytesIsMismatch"
	bothSubstrateGuardName = "TestAnIntactBodyIsStillServedByBothSubstrates"
	irohSizeOpenItemName   = "TestIrohSizeDisagreementIsRecordedOpen"
)

// kuboCatStub is a stand-in Kubo API whose /api/v0/cat hands back whatever bytes
// the test chose. It answers the one endpoint Get uses and nothing else.
type kuboCatStub struct {
	served []byte
	status int
}

func (k kuboCatStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/v0/cat") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if k.status != 0 {
		w.WriteHeader(k.status)
		return
	}
	_, _ = w.Write(k.served)
}

// ipfsStoreOverKubo builds the real IPFSStore with its index pre-populated, so
// Get reaches the read leg without needing a live daemon to have added anything.
func ipfsStoreOverKubo(t *testing.T, served []byte, size int, status int) *IPFSStore {
	t.Helper()
	srv := httptest.NewServer(kuboCatStub{served: served, status: status})
	t.Cleanup(srv.Close)
	st := &IPFSStore{
		api:     srv.URL,
		http:    srv.Client(),
		idxPath: filepath.Join(t.TempDir(), "idx.json"),
		index:   map[string]ipfsEntry{},
	}
	return st
}

// ipfsIndexFor records `size` against `cid`, naming a path the stub will serve.
func ipfsIndexFor(st *IPFSStore, cid [32]byte, size int) {
	st.index[hex.EncodeToString(cid[:])] = ipfsEntry{
		Path:     "bafytest",
		Deadline: 0,
		Size:     size,
	}
}

// irohLiar is an irohCommandRunner that ADDED the right body and now SERVES
// different bytes -- the substituted-provider case.
type irohLiar struct {
	addBody   []byte
	serveBody []byte
	locator   [32]byte
}

func (r *irohLiar) add(path string) ([]byte, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r.addBody = append([]byte(nil), body...)
	return []byte(hex.EncodeToString(r.locator[:]) + "\n"), nil
}

func (r *irohLiar) get(string) ([]byte, error) {
	return append([]byte(nil), r.serveBody...), nil
}

// --------------------------------------------------------------- the guards --

// TestAnIPFSNodeThatServesWrongBytesIsMismatch is THE GUARD for the IPFS read
// leg: a daemon that returns different content than it stored is refused, and
// the refusal is ErrBodyMismatch so a caller can tell substitution from absence.
func TestAnIPFSNodeThatServesWrongBytesIsMismatch(t *testing.T) {
	good := []byte("the real ciphertext for this cid")
	lie := []byte("A COMPLETELY DIFFERENT BODY THE NODE HANDED BACK")
	cid := crypto.CID(good)
	if crypto.CID(lie) == cid {
		t.Fatal("fixture error: the two bodies collide, so this arm cannot bite")
	}

	st := ipfsStoreOverKubo(t, lie, len(good), 0)
	ipfsIndexFor(st, cid, len(good))

	got, err := st.Get(cid)
	if err == nil {
		t.Fatalf("Get served bytes that do not hash to the CID asked for: %q. "+
			"The caller's next move is to decrypt them.", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("refused with %v, want ErrBodyMismatch: on every other substrate "+
			"this same corruption is classifiable, and internal/relay/relay.go:947 "+
			"drops a mismatch terminally while retrying anything else -- so a relay "+
			"holding an IPFS body would retry a substitution to the burn deadline", err)
	}
	if len(got) != 0 {
		t.Fatalf("the refused body was ALSO returned (%q); a refusal that hands "+
			"back the bytes is not a refusal", got)
	}
	// The wording is part of the contract: it tells an operator WHICH mirror
	// lied, and an existing test pins it.
	if !strings.Contains(err.Error(), "INTEGRITY FAILURE") {
		t.Fatalf("the refusal no longer says INTEGRITY FAILURE (%q), which is the "+
			"only thing distinguishing a lying IPFS node from a hung one", err)
	}
}

// TestAnIrohSidecarThatServesWrongBytesIsMismatch is THE GUARD for the Iroh read
// leg on the REMOTE-RECEIVER path: no local index entry, so the size check is
// skipped and the digest comparison is the only integrity guard that runs.
func TestAnIrohSidecarThatServesWrongBytesIsMismatch(t *testing.T) {
	good := []byte("the original ciphertext the sender stored")
	cid := crypto.CID(good)
	locator := [32]byte{0x61, 0xB2}
	liar := &irohLiar{serveBody: []byte("tampered ciphertext of a different length entirely"), locator: locator}

	receiver := &IrohStore{cmd: "fake", runner: liar, index: map[string]irohEntry{}}

	got, err := receiver.GetWithLocator(cid, locator)
	if err == nil {
		t.Fatalf("GetWithLocator served bytes that do not hash to the CID asked "+
			"for: %q. This is the documented 'SHA-256 stays authoritative even if "+
			"the provider lies' case.", got)
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("refused with %v, want ErrBodyMismatch. On this path the size "+
			"check is skipped (no local index entry), so this comparison is the ONLY "+
			"integrity guard -- and an unclassified refusal is indistinguishable from "+
			"a timeout to every caller that switches on the sentinel", err)
	}
	if !strings.Contains(err.Error(), "INTEGRITY FAILURE") {
		t.Fatalf("the refusal no longer says INTEGRITY FAILURE (%q)", err)
	}
}

// TestAnIntactBodyIsStillServedByBothSubstrates stops both guards above from
// passing on a store that refuses reads outright, which would destroy the
// messenger rather than harden it.
func TestAnIntactBodyIsStillServedByBothSubstrates(t *testing.T) {
	good := []byte("the real ciphertext for this cid")
	cid := crypto.CID(good)

	st := ipfsStoreOverKubo(t, good, len(good), 0)
	ipfsIndexFor(st, cid, len(good))
	got, err := st.Get(cid)
	if err != nil {
		t.Fatalf("an intact IPFS body was refused: %v", err)
	}
	if string(got) != string(good) {
		t.Fatalf("IPFS served %q, want %q", got, good)
	}

	locator := [32]byte{0x62, 0xB2}
	honest := &irohLiar{serveBody: good, locator: locator}
	receiver := &IrohStore{cmd: "fake", runner: honest, index: map[string]irohEntry{}}
	got2, err := receiver.GetWithLocator(cid, locator)
	if err != nil {
		t.Fatalf("an intact Iroh body was refused: %v", err)
	}
	if string(got2) != string(good) {
		t.Fatalf("Iroh served %q, want %q", got2, good)
	}
}

// TestIrohDifferentLengthSubstitutionIsMismatch is the arm that used to RECORD
// this case as open. A provider serving a body of a DIFFERENT LENGTH than the
// index expects is still a substitution, and the caller needs the same terminal
// verdict as any other substitution -- otherwise relay.go:947 retries it to the
// burn deadline while holding bytes it can never deliver.
//
// The length is what makes this bite: before the reorder these bytes left
// through the size branch, so the digest was never consulted and the verdict
// was indistinguishable from a timeout.
func TestIrohDifferentLengthSubstitutionIsMismatch(t *testing.T) {
	good := []byte("the original ciphertext")
	cid := crypto.CID(good)
	locator := [32]byte{0x63, 0xB2}
	liar := &irohLiar{serveBody: []byte("short"), locator: locator}

	// known == true: an index entry exists, so the size check runs first.
	receiver := &IrohStore{cmd: "fake", runner: liar, index: map[string]irohEntry{
		irohHex(cid): {IrohHash: irohHex(locator), Size: len(good)},
	}}

	_, err := receiver.GetWithLocator(cid, locator)
	if err == nil {
		t.Fatal("a short substituted body was served; the guard above cannot be " +
			"measuring anything if a wrong-length lie is accepted")
	}
	if !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("a wrong-length substitution was refused with %v, want "+
			"ErrBodyMismatch. internal/relay/relay.go:947 drops a mismatch "+
			"terminally and retries every other read error, so an unclassified "+
			"refusal has the relay retrying a lie to the burn deadline", err)
	}
	if !strings.Contains(err.Error(), "INTEGRITY FAILURE") {
		t.Fatalf("the refusal no longer says INTEGRITY FAILURE (%q), which is "+
			"the only thing distinguishing a lying provider from a missing body", err)
	}
}

// TestIrohStaleIndexSizeDisagreementKeepsItsOwnError is the arm that stops the
// fix above from being a DELETION. The size comparison still runs and still has
// teeth; what changed is that it now only speaks when the digest agrees.
//
// The fixture is a stale index, not a liar: the provider serves the TRUE bytes
// for this cid, so the caller is holding the right content under the right
// address, and only the local `Size` field disagrees. That deserves its own
// words -- rebuild the index -- rather than ErrBodyMismatch, which tells the
// operator to distrust a store that told the truth.
func TestIrohStaleIndexSizeDisagreementKeepsItsOwnError(t *testing.T) {
	good := []byte("the original ciphertext")
	cid := crypto.CID(good)
	locator := [32]byte{0x64, 0xB2}
	honest := &irohLiar{serveBody: good, locator: locator}

	receiver := &IrohStore{cmd: "fake", runner: honest, index: map[string]irohEntry{
		// Size deliberately wrong: the bytes are right, the bookkeeping is not.
		// This is the ONLY way both checks can disagree in this direction, since
		// a matching digest forces the true length.
		irohHex(cid): {IrohHash: irohHex(locator), Size: len(good) + 7},
	}}

	got, err := receiver.GetWithLocator(cid, locator)
	if !errors.Is(err, ErrBodyMismatch) {
		if err == nil {
			t.Fatalf("a stale index served %q with no word about the disagreement, "+
				"so the size check no longer runs at all", got)
		}
		if !strings.Contains(err.Error(), "size does not match local index") {
			t.Fatalf("a stale index reports %v, want the size disagreement it "+
				"actually found", err)
		}
		return
	}
	t.Fatalf("right bytes under a stale Size were reported as ErrBodyMismatch "+
		"(%v): that tells an operator to distrust a store that served exactly "+
		"the committed bytes", err)
}

// ------------------------------------------------------------------ controls --

// gitBlob returns one pinned blob's text, failing the test if it is absent: a
// control whose fixture is missing measures nothing.
func gitBlob(t *testing.T, sha string) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", sha, err)
	}
	return string(out)
}

// controlOverlayBlob runs ONE guard by name against a pre-fix blob overlaying
// `target`, and requires it to fail on its own assertion rather than on a build
// error. A control that dies of a build error has measured nothing.
func controlOverlayBlob(t *testing.T, guardName, sha, targetRel string,
	anchorMustContain []string) {
	t.Helper()

	source := gitBlob(t, sha)
	// Pin the ARTIFACT, not the topic: the blob must be the read leg BEFORE the
	// fix, so it must carry the integrity check and must NOT yet wrap the
	// sentinel.
	if strings.Contains(source, "ErrBodyMismatch") {
		t.Fatalf("the pinned blob %s already wraps ErrBodyMismatch, so this "+
			"control would measure nothing", sha)
	}
	for _, anchor := range anchorMustContain {
		if !strings.Contains(source, anchor) {
			t.Fatalf("the pinned blob does not contain %q, so the control is "+
				"reading something other than the store's own read path", anchor)
		}
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	dest := filepath.Join(work, filepath.Base(targetRel))
	if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix %s: %v", targetRel, err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {filepath.Join(root, filepath.FromSlash(targetRel)): dest},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^"+guardName+"$", "-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the guard PASSED against the pre-fix %s, which refuses a "+
			"mismatched body WITHOUT the sentinel -- so the guard measures nothing."+
			"\noutput:\n%s", targetRel, lastLines(text, 12))
	}
	for _, buildFailure := range []string{"build failed", "cannot find",
		"[build constraints", "undefined:"} {
		if strings.Contains(text, buildFailure) {
			t.Fatalf("the control died of a build error instead of the defect, so "+
				"it measured nothing:\n%s", lastLines(text, 12))
		}
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the control did not report a test failure at all:\n%s",
			lastLines(text, 12))
	}
}

// TestControlIPFSSentinelIsLoadBearing fails if the fix is reverted.
func TestControlIPFSSentinelIsLoadBearing(t *testing.T) {
	controlOverlayBlob(t, ipfsMismatchGuardName, preFixIPFSSentinelBlob,
		"internal/store/ipfsstore.go",
		[]string{
			"func (s *IPFSStore) Get(cid [32]byte) ([]byte, error) {",
			"sha256.Sum256(raw); got != cid",
			"INTEGRITY FAILURE",
		})
}

// TestControlIrohCheckOrderIsLoadBearing fails if the reorder is reverted.
//
// The pinned blob WRAPS ErrBodyMismatch -- it is the tree after the earlier
// sentinel fix -- so this control isolates the SECOND defect on its own: that
// blob still tests the length before hashing, so a different-length
// substitution leaves through the size branch and the arm above fails. Without
// this, the arm above would pass for either fix and neither would be load
// bearing.
func TestControlIrohCheckOrderIsLoadBearing(t *testing.T) {
	source := gitBlob(t, preFixIrohOrderingBlob)
	// Pin the ARTIFACT: the blob must carry BOTH the sentinel and the
	// size-before-digest order, or it is not the state this control claims.
	if !strings.Contains(source, "ErrBodyMismatch") {
		t.Fatalf("the pinned blob %s does not wrap ErrBodyMismatch, so it is the "+
			"pre-sentinel state and this control cannot isolate the ORDERING", 
			preFixIrohOrderingBlob)
	}
	sizeAt := strings.Index(source, "if known && len(out) != entry.Size {")
	hashAt := strings.Index(source, "if sha256.Sum256(out) != cid {")
	if sizeAt < 0 || hashAt < 0 {
		t.Fatalf("the pinned blob lacks one of the two checks (size=%d hash=%d), "+
			"so it is not the tree this control describes", sizeAt, hashAt)
	}
	if sizeAt > hashAt {
		t.Fatalf("the pinned blob already asks the digest first (size=%d hash=%d), "+
			"so it is already fixed and this control would measure nothing",
			sizeAt, hashAt)
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	dest := filepath.Join(work, "irohstore.go")
	if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix irohstore.go: %v", err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{
		"Replace": {filepath.Join(root, "internal", "store", "irohstore.go"): dest},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/store/",
		"-run", "^TestIrohDifferentLengthSubstitutionIsMismatch$",
		"-count=1", "-overlay", overlayPath)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the guard PASSED against the pre-fix ORDERING blob, which "+
			"compares the length before hashing -- so the arm measures nothing:"+
			"\n%s", lastLines(text, 12))
	}
	for _, buildFailure := range []string{"build failed", "cannot find",
		"[build constraints", "undefined:"} {
		if strings.Contains(text, buildFailure) {
			t.Fatalf("the control died of a build error instead of the defect, so "+
				"it measured nothing:\n%s", lastLines(text, 12))
		}
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the control did not report a test failure at all:\n%s",
			lastLines(text, 12))
	}
}

// TestControlIrohSentinelIsLoadBearing fails if the fix is reverted.
func TestControlIrohSentinelIsLoadBearing(t *testing.T) {
	controlOverlayBlob(t, irohMismatchGuardName, preFixIrohSentinelBlob,
		"internal/store/irohstore.go",
		[]string{
			"func (s *IrohStore) GetWithLocator(cid [32]byte, locator [32]byte) ([]byte, error) {",
			"sha256.Sum256(out) != cid",
			"INTEGRITY FAILURE",
		})
}

// TestControlTheIntactBodyArmIsNotVacuous proves the positive arm can also fail:
// if the stub served a DIFFERENT body than was indexed, the intact-body guard
// must refuse it. Without this the arm above could pass on a store that never
// checked anything at all.
func TestControlTheIntactBodyArmIsNotVacuous(t *testing.T) {
	good := []byte("the body the index believes it holds")
	other := []byte("a body it does not hash to")
	cid := crypto.CID(good)
	st := ipfsStoreOverKubo(t, other, len(good), 0)
	ipfsIndexFor(st, cid, len(good))

	if _, err := st.Get(cid); err == nil {
		t.Fatal("the intact-body arm would pass on a store that serves whatever " +
			"the node returns, so it measures nothing")
	}
	_ = fmt.Sprintf("%v", time.Now()) // keep the import set stable across edits
}
