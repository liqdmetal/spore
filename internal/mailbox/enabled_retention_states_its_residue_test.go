package mailbox

// THE POLICY THAT IS IN FORCE DID NOT STATE ITS RESIDUE, while both opt-out
// branches did.
//
// ROADMAP-PRODUCTION.md bar 4 is "the data-at-rest story matches the
// data-on-chain story", and its stated residual is that an undated legacy
// record cannot have a TTL applied and is DROPPED rather than retained.
//
// retention.go was taught to say that at ttl <= 0 -- retention_test.go and
// retention_states_the_residue_it_keeps_test.go pin both disabled branches
// word for word, including that a pass at those settings still REMOVES
// unrecoverable corrupt lines and still SEALS surviving plaintext. The branch
// an ordinary operator actually runs -- ttl > 0 -- said only:
//
//	"720h0m0s (a message older than this is dropped)"
//
// MEASURED 2026-12-03 at 1f41cff, driving the real Trim at DefaultLogTTL (720h)
// over a four-record log (one undated legacy record, one stamped 200 days
// AHEAD, one stamped 400 days old, one fresh):
//
//	RetentionText(720h) = "720h0m0s (a message older than this is dropped)"
//	TrimReport          kept 2, rotted 1, undated 1, future 1
//	surviving           future, live
//
// So two of four records leaving the log and one being REWRITTEN are announced
// as "a message older than this is dropped", which describes 1 of the 3 events.
// The undated drop is bar 4's own named residual; the future-stamp re-stamp is
// a rewrite of a record's metadata.
//
// WHY IT IS NOT PEDANTRY. This line is printed ONCE, at startup, and it is how
// an operator confirms the retention window they typed is the one running. A
// mailbox whose whole promise is being compostable must not understate what it
// removes, and an undated record is destroyed by a policy that says only
// "older than".
//
// WHAT IS ASSERTED
//  1. the enabled branch names the undated drop (the bar-4 residual);
//  2. the enabled branch names the future-stamp rewrite (the third event);
//  3. it still quotes the configured ttl in its own form;
//  4. it is NOT rendered with the opt-out clause (anti-overreach);
//  5. the wording is tied to what a REAL Trim at that ttl does, so the sentence
//     cannot drift from the behaviour;
//  6. CONTROL by text: the pinned pre-fix blob carries the old wording and
//     neither residue clause;
//  7. CONTROL by value: the same blob applied through a go build overlay must
//     make the guards FAIL, and fail for the right reason.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// retentionEnabledPrefixSHA is internal/mailbox/retention.go as it stood before
// the enabled branch was taught its residue: 64241e49, carried by 1f41cff.
// PINNED, never HEAD -- committing the fix moves HEAD onto the fixed tree.
const retentionEnabledPrefixSHA = "64241e4976dd1ea5f76541e4048d13625f3fe137"

// enabledRetentionGuards are the arms the overlay control demands must FAIL on
// the pre-fix retention.go. Named once so the overlay run and the fixed run
// cannot drift apart.
const enabledRetentionGuards = "TestEnabledPolicyNamesTheUndatedDrop|" +
	"TestEnabledPolicyNamesTheFutureStampRewrite|" +
	"TestTheEnabledPolicyMatchesWhatATrimActuallyDoes"

func TestEnabledPolicyNamesTheUndatedDrop(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	lower := strings.ToLower(got)
	if !strings.Contains(lower, "undated") &&
		!strings.Contains(lower, "cannot be proven") &&
		!strings.Contains(lower, "age cannot") {
		t.Fatalf("the ENABLED retention policy does not state that a record whose "+
			"age cannot be proven is dropped rather than retained, though a real "+
			"Trim at this setting destroys exactly that record (bar 4's own named "+
			"residual): %q", got)
	}
}

func TestEnabledPolicyNamesTheFutureStampRewrite(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	lower := strings.ToLower(got)
	if !strings.Contains(lower, "ahead") &&
		!strings.Contains(lower, "clock") &&
		!strings.Contains(lower, "re-stamp") &&
		!strings.Contains(lower, "restamp") {
		t.Fatalf("the ENABLED retention policy does not state that a record stamped "+
			"ahead of this machine's clock is re-stamped, though a real Trim at "+
			"this setting rewrites such a record's timestamp: %q", got)
	}
}

func TestEnabledPolicyStillQuotesTheWindow(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	if !strings.Contains(got, DefaultLogTTL.String()) {
		t.Fatalf("the enabled policy no longer quotes the configured ttl in its own "+
			"form, so the operator cannot read the window they set: %q", got)
	}
	if strings.Contains(got, "DISABLED") {
		t.Fatalf("an enabled policy is rendered as disabled: %q", got)
	}
}

func TestEnabledPolicyDoesNotBorrowTheOptOutClause(t *testing.T) {
	got := RetentionText(DefaultLogTTL)
	if strings.Contains(strings.ToUpper(got), "AGE (TTL") {
		t.Fatalf("the enabled policy is rendered with the opt-out clause, which "+
			"describes a policy that is not in force: %q", got)
	}
}

// TestTheEnabledPolicyMatchesWhatATrimActuallyDoes ties the sentence to the
// behaviour in one test. A wording pin alone can drift from the code it
// describes; this arm builds the exact log the measurement used, runs the real
// Trim, and requires every event to be an event the wording names too.
//
// IT READS THE LOG, NOT TrimReport, and that is deliberate on two counts.
// First, a report is the trim's own account of itself; an arm that checked the
// sentence against the report would compare two renderings of one event rather
// than compare either to what happened on disk. Second, three sibling controls
// in this package replay a PRE-FIX log.go through `go test -overlay`, and the
// pinned blobs predate TrimReport.Future -- naming that field here would make
// every one of those controls fail to COMPILE, which is a control that dies of
// a build error and therefore measures nothing. `All()`, `Count()` and
// `Message.ReceivedAt` exist in all three pinned revisions, so this arm compiles
// everywhere it is dragged in.
func TestTheEnabledPolicyMatchesWhatATrimActuallyDoes(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	futureStamp := now.Add(200 * 24 * time.Hour).Unix()
	for _, msg := range []Message{
		{Kind: "text", TxID: "undated", Text: "no timestamp"},
		{Kind: "text", TxID: "future", Text: "ahead", ReceivedAt: futureStamp},
		{Kind: "text", TxID: "aged", Text: "old",
			ReceivedAt: now.Add(-400 * 24 * time.Hour).Unix()},
		{Kind: "text", TxID: "live", Text: "hi", ReceivedAt: now.Unix()},
	} {
		if err := m.log.Add(msg); err != nil {
			t.Fatal(err)
		}
	}
	before, err := m.log.Count()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.log.Trim(now, DefaultLogTTL); err != nil {
		t.Fatal(err)
	}

	surviving, err := m.log.All()
	if err != nil {
		t.Fatal(err)
	}
	byTxID := map[string]Message{}
	for _, msg := range surviving {
		byTxID[msg.TxID] = msg
	}

	// PRECONDITIONS: this fixture must actually perform all three events, or
	// the wording is being compared against a pass that did nothing.
	if _, still := byTxID["undated"]; still {
		t.Fatalf("precondition: the undated record survived, so this fixture never " +
			"exercised the undated drop it is comparing the wording to")
	}
	if _, still := byTxID["aged"]; still {
		t.Fatalf("precondition: the aged record survived, so this fixture never " +
			"exercised the age drop")
	}
	futureRec, keptFuture := byTxID["future"]
	if !keptFuture {
		t.Fatalf("precondition: the future-stamped record was dropped, so this " +
			"fixture never exercised the re-stamp")
	}
	if futureRec.ReceivedAt == futureStamp {
		t.Fatalf("precondition: the future-stamped record kept its stamp, so this " +
			"fixture never exercised the re-stamp")
	}
	if len(surviving) >= before {
		t.Fatalf("precondition: %d lines in, %d out -- nothing was dropped, so the "+
			"wording is being compared to a pass that removed nothing",
			before, len(surviving))
	}

	text := strings.ToLower(RetentionText(DefaultLogTTL))
	if !strings.Contains(text, "cannot be proven") &&
		!strings.Contains(text, "undated") {
		t.Fatalf("the pass DROPPED the undated record on disk and the policy text "+
			"does not say so: %q", text)
	}
	if !strings.Contains(text, "ahead") && !strings.Contains(text, "re-stamp") &&
		!strings.Contains(text, "restamp") {
		t.Fatalf("the pass RE-STAMPED a record whose %d stamp was ahead of the trim "+
			"clock and the policy text does not say so: %q", futureStamp, text)
	}
}

// ---------------------------------------------------------------- control ---

// TestControlThePreFixEnabledTextNamesNeitherResidue checks the pinned blob
// directly: it must carry the old enabled wording and NEITHER residue clause.
func TestControlThePreFixEnabledTextNamesNeitherResidue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		// NOT a skip. A control that skips is indistinguishable from a passing
		// one, and this repo has already been burned by that.
		t.Fatal("git not available, so this control has measured nothing")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	out, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob",
		retentionEnabledPrefixSHA).Output()
	if err != nil {
		t.Fatalf("cannot materialise the pinned pre-fix blob %s, so this control "+
			"has measured nothing: %v", retentionEnabledPrefixSHA[:12], err)
	}
	pre := string(out)

	// It must be the ENABLED branch as it was: renders "older than".
	if !strings.Contains(pre, "a message older than this is dropped") {
		t.Fatalf("the pinned blob %s does not carry the pre-fix enabled wording, "+
			"so it is not the source that had the defect",
			retentionEnabledPrefixSHA[:12])
	}
	if strings.Contains(pre, "cannot be proven") {
		t.Fatalf("the pinned blob %s already names the undated drop, so this "+
			"control measures nothing", retentionEnabledPrefixSHA[:12])
	}
	if strings.Contains(pre, "re-stamped") ||
		strings.Contains(pre, "stamped ahead") {
		t.Fatalf("the pinned blob %s already names the future-stamp rewrite, so "+
			"this control measures nothing", retentionEnabledPrefixSHA[:12])
	}
}

// TestControlTheEnabledGuardsFailByValue applies the PINNED pre-fix
// retention.go through a go build overlay and demands the guards FAIL for the
// right reason. The text comparison above shows the blob differs; only this arm
// shows the ARMS BITE against the source that had the defect.
func TestControlTheEnabledGuardsFailByValue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("git not available, so this control has measured nothing")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatal("go not available, so this control has measured nothing")
	}
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("module root: %v", err)
	}
	src, err := exec.Command("git", "-C", moduleRoot, "cat-file", "blob",
		retentionEnabledPrefixSHA).Output()
	if err != nil {
		t.Fatalf("cannot materialise the pinned pre-fix blob %s: %v",
			retentionEnabledPrefixSHA[:12], err)
	}
	target := filepath.Join(moduleRoot, "internal", "mailbox", "retention.go")

	dir := t.TempDir()
	prefix := filepath.Join(dir, "retention_prefix.go")
	if err := os.WriteFile(prefix, src, 0o644); err != nil {
		t.Fatalf("write pre-fix source: %v", err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	overlay, err := json.Marshal(map[string]any{
		"Replace": map[string]string{target: prefix},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o644); err != nil {
		t.Fatalf("write overlay: %v", err)
	}

	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", enabledRetentionGuards, "-count=1", "-overlay", overlayPath)
	cmd.Dir = moduleRoot
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("the guards PASSED against pre-fix retention.go %s, so at least "+
			"one of them does not measure the defect it names:\n%s",
			retentionEnabledPrefixSHA[:12], enabledTail(out))
	}
	// A control that fails to BUILD has failed by absence, not by value.
	for _, absent := range [][]byte{
		[]byte("build failed"), []byte("cannot find package"),
		[]byte("undefined:"), []byte("too many errors"),
	} {
		if bytes.Contains(out, absent) {
			t.Fatalf("the pre-fix arm did not COMPILE (%s), so it failed by "+
				"absence rather than by value:\n%s", absent, enabledTail(out))
		}
	}
	if !bytes.Contains(out, []byte("--- FAIL")) {
		t.Fatalf("the pre-fix arm failed without an assertion failing (a timeout, "+
			"a panic or a harness error is not a measurement):\n%s",
			enabledTail(out))
	}
	for _, name := range []string{
		"TestEnabledPolicyNamesTheUndatedDrop",
		"TestEnabledPolicyNamesTheFutureStampRewrite",
	} {
		if !bytes.Contains(out, []byte("--- FAIL: "+name)) {
			t.Fatalf("%s did not fail against the pre-fix text, so that arm does "+
				"not bound the defect it names:\n%s", name, enabledTail(out))
		}
	}
	t.Logf("guards caught the pre-fix retention.go: %s", enabledTail(out))
}

// enabledTail is this file's OWN tail helper. A file that a control replaces
// must not provide symbols other tests depend on, and this file's controls
// replace retention.go, so everything here must stay local to it.
func enabledTail(b []byte) string {
	const keep = 2500
	if len(b) > keep {
		return string(b[len(b)-keep:])
	}
	return string(b)
}
