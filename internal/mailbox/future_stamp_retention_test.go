package mailbox

// A record stamped AHEAD of the trim clock could never rot.
//
// WHY THIS EXISTS
// ---------------
// Trim applies the TTL with one age test::
//
//	if m.ReceivedAt < cut {   // cut = now.Add(-ttl).Unix()
//	        rotted++
//	        continue
//	}
//
// A stamp in the FUTURE is never less than `cut`, whatever `now` becomes, so
// the guard's own precondition could not fire and the record was retained for
// ever. The undated case was fixed on the principle that a TTL which cannot be
// applied is not a TTL (`ReceivedAt <= 0` -> undated -> dropped); a future
// stamp is the same unprovable age from the other side, and it was left open.
//
// MEASURED 2026-12-05 at 670d01ee, driving the real log::
//
//	Add(future-tx, ReceivedAt = now + 100 years)
//	Add(fresh-tx,  ReceivedAt = now)
//	Trim(now + 365 days, DefaultLogTTL = 30 days)
//	-> kept=1 rotted=1 undated=0
//	   survivor: txid="future-tx" received_at=4949399136
//
// A record a century ahead survived a full YEAR of trims under a 30-day TTL
// while the fresh message beside it rotted. Roadmap P0-5 failed as a
// measurement: unbounded retention nothing ages out, reached without the user
// ever asking for it.
//
// WHY REPAIR AND NOT DROP
// -----------------------
// ReceivedAt is stamped by THIS process (Mailbox.Deliver sets
// time.Now().Unix()), so an implausible stamp means the local clock moved --
// NTP correction, a suspended VM, a dual-boot RTC, a user fixing the date --
// not that the message is illegitimate. Destroying live mail because a clock
// was wrong is worse than the unbounded retention it fixes. So Trim re-stamps
// the record to the trim time: retention applies from there, the message
// survives, and TrimReport.Future says how many were repaired so a rewritten
// timestamp cannot pass as a clean pass.
//
// The skew allowance is deliberately not zero: NTP slews by seconds and a
// resumed VM can jump by minutes, and re-stamping mail that arrived while the
// clock was a few seconds fast would rewrite stamps for no reason.
//
// NEGATIVE CONTROL
// ----------------
// The pin is a git blob sha (670d01ee), never `git show HEAD:` -- HEAD becomes
// the fix the moment this is committed. The control re-runs THIS FILE under
// `go test -overlay` with log.go replaced by the pinned pre-fix bytes, and
// requires that run to FAIL BY VALUE on the stamp assertion.
//
// Every assertion here therefore touches only API present on BOTH trees
// (TrimReport.Kept, TrimReport.Rotted, All(), Message.ReceivedAt). An earlier
// draft of this file also asserted the new TrimReport.Future counter in the
// same file, and the control then failed to COMPILE on the pre-fix tree -- a
// failure by ABSENCE, which proves nothing about behaviour and is exactly the
// shape this control exists to reject. The arms that name the new field live in
// future_stamp_repair_is_counted_test.go, which the control replaces with a
// stub so the pre-fix package still builds and the guard can actually run.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The pre-fix blob of internal/mailbox/log.go. A literal, NOT `HEAD:` and not
// `HEAD~1:`: the commit landing this fix must not move the control's subject.
const futurePrefixBlob = "670d01eeef9a0a1ff787251c5c799e630c8477bc"

const (
	// Present only BEFORE the fix, and only AFTER it.
	futurePrefixSentinel = "if m.ReceivedAt < cut {"
	futureFixedMarker    = "maxClockSkew"
	// The guard subprocess must fail on this text, so the failure names itself.
	futureGuardMessage = "is still ahead of the trim clock"
	// The sibling file that names the new TrimReport field. The control stubs
	// it out on the pre-fix tree rather than letting it break the build.
	futureCountedFileName = "future_stamp_repair_is_counted_test.go"

	// legacyRewriteFileName names TrimReport.Reencrypted and calls
	// TrimReport.Repaired(), neither of which exists at futurePrefixBlob. Added
	// 2026-12-06, when that file started breaking this control: without the
	// stub the pre-fix package will not COMPILE, and a control that dies at
	// build time fails by absence rather than by value.
	legacyRewriteFileName = "legacy_plaintext_rewrite_is_reported_test.go"

	// destroyedSealedFileName names TrimReport.Reencrypted and TrimReport.Repaired
	// too, and exists only in the FIXED tree, so it must be stubbed for the same
	// reason legacyRewriteFileName is: a control that dies at build time fails by
	// absence and proves nothing. Added 2026-12-07 with that file.
	destroyedSealedFileName = "destroyed_plaintext_is_not_reported_sealed_test.go"
)

func futureLog(t *testing.T) *MessageLog {
	t.Helper()
	m, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return m.log
}

func futureMsg(txid string, receivedAt int64) Message {
	return Message{Kind: "text", TxID: txid, Sender: "peer",
		ReceivedAt: receivedAt, Text: "body of " + txid}
}

func survivor(l *MessageLog, txid string) (Message, bool) {
	all, err := l.All()
	if err != nil {
		return Message{}, false
	}
	for _, m := range all {
		if m.TxID == txid {
			return m, true
		}
	}
	return Message{}, false
}

// ---------------------------------------------------------------------------
// THE GUARD. Runs on the fixed tree, and under overlay on the pre-fix tree.
// ---------------------------------------------------------------------------

// TestFutureDatedRecordCannotOutliveTheTTL asserts the retention property, not
// the implementation: after a trim a year past the write, no surviving record
// may still carry a stamp ahead of the trim clock, and no message may have been
// destroyed to achieve that.
func TestFutureDatedRecordCannotOutliveTheTTL(t *testing.T) {
	l := futureLog(t)
	now := time.Now()
	futureAt := now.Add(100 * 365 * 24 * time.Hour).Unix()
	later := now.Add(365 * 24 * time.Hour)

	if err := l.Add(futureMsg("future-tx", futureAt)); err != nil {
		t.Fatalf("Add future: %v", err)
	}
	// OWN ERROR, caught while writing this: the first draft stamped this
	// control record at `now`, a FULL YEAR before the trim clock, so the
	// ordinary TTL rotted it correctly and the guard failed on its own wrong
	// fixture rather than on a defect. It must be recent RELATIVE TO THE TRIM
	// CLOCK for "only the future stamp is repaired" to mean anything.
	if err := l.Add(futureMsg("fresh-tx", later.Add(-time.Hour).Unix())); err != nil {
		t.Fatalf("Add fresh: %v", err)
	}

	if _, err := l.Trim(later, DefaultLogTTL); err != nil {
		t.Fatalf("Trim: %v", err)
	}

	m, ok := survivor(l, "future-tx")
	if !ok {
		t.Fatal("the future-dated record was DESTROYED; a clock skew must not " +
			"cost the user a message -- it must be re-stamped, not deleted")
	}
	if m.ReceivedAt > later.Unix() {
		t.Fatalf("txid future-tx received_at=%d %s (%d), so no future trim can "+
			"ever age it out and retention is unbounded",
			m.ReceivedAt, futureGuardMessage, later.Unix())
	}
	if _, ok := survivor(l, "fresh-tx"); !ok {
		t.Fatal("the fresh record was destroyed by a trim that must only repair")
	}
}

// ---------------------------------------------------------------------------
// COUNTER-ARMS: these must pass on BOTH trees, so they live here.
// ---------------------------------------------------------------------------

func TestASmallClockSkewIsNotRepaired(t *testing.T) {
	// Ordinary NTP slew must not rewrite stamps. Passes on both trees, which is
	// the point: it stops a fix from clamping every slightly-early record.
	l := futureLog(t)
	now := time.Now()
	skewed := now.Add(30 * time.Second).Unix()
	if err := l.Add(futureMsg("skew", skewed)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := l.Trim(now, DefaultLogTTL); err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if m, ok := survivor(l, "skew"); ok && m.ReceivedAt != skewed {
		t.Fatalf("a tolerated %s skew was re-stamped (%d -> %d)",
			30*time.Second, skewed, m.ReceivedAt)
	}
}

func TestGenuineRotStillRots(t *testing.T) {
	// The repair branch must not swallow the ordinary TTL.
	l := futureLog(t)
	now := time.Now()
	if err := l.Add(futureMsg("old",
		now.Add(-DefaultLogTTL-time.Hour).Unix())); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := l.Add(futureMsg("new", now.Unix())); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(now, DefaultLogTTL)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Rotted != 1 || rep.Kept != 1 {
		t.Fatalf("ordinary rot broke: %s", rep)
	}
	if _, ok := survivor(l, "old"); ok {
		t.Fatal("an expired record survived")
	}
}

func TestRetentionDisabledStillKeepsEverything(t *testing.T) {
	// ttl <= 0 is the user opting out of rot; it must not start rewriting the
	// timestamps of records they did not ask to be touched.
	l := futureLog(t)
	now := time.Now()
	futureAt := now.Add(100 * 365 * 24 * time.Hour).Unix()
	if err := l.Add(futureMsg("future-tx", futureAt)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	rep, err := l.Trim(now, 0)
	if err != nil {
		t.Fatalf("Trim: %v", err)
	}
	if rep.Kept != 1 || rep.Rotted != 0 {
		t.Fatalf("ttl 0 must keep everything: %s", rep)
	}
	if m, ok := survivor(l, "future-tx"); ok && m.ReceivedAt != futureAt {
		t.Fatalf("ttl 0 re-stamped a record: %d -> %d", futureAt, m.ReceivedAt)
	}
}

// ---------------------------------------------------------------------------
// NEGATIVE CONTROL
// ---------------------------------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	return root
}

func pinnedPrefixSource(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "-p",
		futurePrefixBlob).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", futurePrefixBlob, err)
	}
	source := string(out)
	if !strings.Contains(source, futurePrefixSentinel) {
		t.Fatalf("the pinned blob lacks the pre-fix spelling; the pin is aimed "+
			"at the wrong artifact. blob=%s", futurePrefixBlob)
	}
	if strings.Contains(source, futureFixedMarker) {
		t.Fatalf("the pinned blob already contains the fix (%q), so it cannot be "+
			"a negative control. blob=%s", futureFixedMarker, futurePrefixBlob)
	}
	return source
}

// TestThePreFixTreeRetainsTheFutureRecordByValue re-runs the guard with log.go
// replaced by the pinned pre-fix bytes and requires it to FAIL on the guard's
// own assertion, quoting the measured future stamp.
func TestThePreFixTreeRetainsTheFutureRecordByValue(t *testing.T) {
	source := pinnedPrefixSource(t)
	root := repoRoot(t)
	work := t.TempDir()

	replacement := filepath.Join(work, "log.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix log.go: %v", err)
	}
	// The sibling arms name TrimReport.Future, which the pre-fix tree does not
	// have. Stub it so the pre-fix package still COMPILES and the guard can
	// actually measure behaviour -- a control that dies at build time fails by
	// absence and proves nothing.
	stub := filepath.Join(work, "stub_test.go")
	if err := os.WriteFile(stub, []byte("package mailbox\n"), 0o600); err != nil {
		t.Fatalf("write stub: %v", err)
	}

	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "log.go"):                replacement,
			filepath.Join(pkgDir, futureCountedFileName):   stub,
			filepath.Join(pkgDir, legacyRewriteFileName):   stub,
			filepath.Join(pkgDir, destroyedSealedFileName): stub,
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
		"-run", "^TestFutureDatedRecordCannotOutliveTheTTL$",
		"-overlay", overlayPath)
	cmd.Dir = root
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard is "+
			"vacuous -- it does not distinguish the defect from the fix. "+
			"Control output:\n%s", text)
	}
	if strings.Contains(text, "build failed") ||
		strings.Contains(text, "undefined:") ||
		strings.Contains(text, "cannot use") {
		t.Fatalf("the control failed to COMPILE against the pre-fix tree, so it "+
			"measured nothing. Control output:\n%s", text)
	}
	if !strings.Contains(text, futureGuardMessage) {
		t.Fatalf("the pre-fix run failed, but not on the stamp assertion, so the "+
			"failure does not demonstrate the defect by value. Control output:"+
			"\n%s", text)
	}
	t.Logf("negative control fires by value on blob %s", futurePrefixBlob)
}
