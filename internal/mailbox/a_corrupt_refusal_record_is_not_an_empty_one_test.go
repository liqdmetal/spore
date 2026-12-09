// A refusal record that is CORRUPT loaded as one that holds NO REFUSALS.
//
// THE DEFECT, MEASURED 2026-12-09 on DESKTOP-V52NF2O at blob ea5e4b13, driving
// the real Open() over a mailbox dir per case and reading RefusalCounts() /
// RefusalRecordError() exactly as `spore mailbox list` does:
//
//	refusals.json = `{"sender_not_pinned": -3, "not_envelope": 2}`
//	    -> counts={not_envelope:2}   recordErr=<nil>
//	refusals.json = `null`
//	    -> counts={}                 recordErr=<nil>
//
// Two separate collapses, both in loadRefusals:
//
//  1. The load loop read `if v > 0`. A negative count is not a count at all --
//     no code path in this package can write one -- so a record holding -3 is
//     corrupt. But `v > 0` dropped it silently: the cause vanished from
//     RefusalCounts() while refusalErr stayed nil, so the surface printed
//     NOTHING. That is the absent-vs-zero shape this very file exists to fix,
//     one layer down: "this record is corrupt" and "nothing was refused" became
//     the same empty map.
//
//  2. `json.Unmarshal([]byte("null"), &raw)` leaves raw nil and returns NO
//     error, so a record whose entire body is `null` -- truncated, hand-edited,
//     written by a tool that is not this one -- loaded as a clean empty map.
//     writeRefusals always writes an OBJECT, so a `null` here cannot have come
//     from this code and cannot be trusted to mean "none".
//
// Both shapes are invisible to every existing check: the JSON is valid, the
// keys are one of the seven known causes (or unknown, which is already handled),
// and the resulting map is empty in the same way as a first-run mailbox.
//
// WHY IT MATTERS. Refusal counts are the ONLY surface that tells an operator
// "pinning enforcement refused an impostor" apart from "nobody wrote to me".
// Those have opposite remedies (pin that signer, versus check your address). A
// corrupt record reported as an empty one tells an operator their armed codec
// has refused nothing when in fact the record is unreadable.
//
// THE FIX. loadRefusals now returns a non-nil error for a `null` body and for
// any negative count, naming the cause and the value. RefusalRecordError() then
// carries it, and reportRefusals() prints "refusals: UNKNOWN — the durable
// refusal record could not be read" instead of silence. A ZERO count is still
// dropped without error: zero is not a refusal, so a record holding one is
// complete and correct.
package mailbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preFixRefusalsLoadSHA is a literal BLOB id of internal/mailbox/refusals_persist.go
// before this fix. Read with `git cat-file blob`; never a revision expression,
// which becomes the fix the moment it commits.
const preFixRefusalsLoadSHA = "ea5e4b132d28679b631ba38dafe788988013ec6b"

// refusalsLoadGuardName is the guard the overlay control re-runs by name. It
// must live in THIS file, which the overlay does not touch.
const refusalsLoadGuardName = "TestACorruptRefusalRecordIsNotAnEmptyOne"

// corruptRefusalCases is the defect table. Each case writes one refusals.json
// and asserts the read path's answer. `wantErr` is whether the record must be
// reported UNKNOWN; `wantCounts` is the surviving map when it is not.
var corruptRefusalCases = []struct {
	name       string
	body       string
	wantErr    bool
	wantCounts map[string]int
}{
	{
		name:    "negative count alone",
		body:    `{"sender_not_pinned": -3}`,
		wantErr: true,
	},
	{
		name:    "negative count beside a good one",
		body:    `{"sender_not_pinned": -3, "not_envelope": 2}`,
		wantErr: true,
	},
	{
		name:    "null record",
		body:    `null`,
		wantErr: true,
	},
	{
		// A ZERO COUNT IS NOT CORRUPT: zero means "this cause was never
		// recorded", which is exactly what an absent key means, so a record
		// holding one is complete. Held so the fix cannot be "reject any
		// record containing a small number" and still pass.
		name:       "zero count is a complete record",
		body:       `{"sender_not_pinned": 0, "not_envelope": 2}`,
		wantErr:    false,
		wantCounts: map[string]int{"not_envelope": 2},
	},
	{
		// An empty OBJECT is a mailbox that has refused nothing, which is a
		// real answer and must stay silent. This is the shape a `null` was
		// indistinguishable from, so the two are held apart by value.
		name:       "empty object is an empty record",
		body:       `{}`,
		wantErr:    false,
		wantCounts: map[string]int{},
	},
	{
		// An unknown cause is STILL RENDERED, never dropped: another build's
		// real refusals must not disappear. Held so the fix cannot widen into
		// "reject keys this build does not know", which is a different and
		// already-fixed defect.
		name:       "unknown cause is preserved",
		body:       `{"totally_invented": 5, "not_envelope": 1}`,
		wantErr:    false,
		wantCounts: map[string]int{"totally_invented": 5, "not_envelope": 1},
	},
	{
		// A syntactically broken record was ALREADY an error before this fix
		// and must stay one, so the control cannot be "we made bad JSON fail".
		name:    "array record is still an error",
		body:    `[1,2,3]`,
		wantErr: true,
	},
	{
		name:       "ordinary record",
		body:       `{"sender_not_pinned": 2}`,
		wantErr:    false,
		wantCounts: map[string]int{"sender_not_pinned": 2},
	},
}

// refusalMailbox writes body as the durable record and opens a real mailbox
// over that directory. A fresh key is minted, so the mailbox needs no fixture.
func corruptRecordMailbox(t *testing.T, body string) *Mailbox {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, refusalsFile), []byte(body), 0o600); err != nil {
		t.Fatalf("write record: %v", err)
	}
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatalf("open mailbox over a record %q: %v", body, err)
	}
	return m
}

// TestACorruptRefusalRecordIsNotAnEmptyOne is the guard.
//
// Every case drives the SAME two calls `spore mailbox list` makes, so a green
// arm here means the operator's surface tells corrupt from empty.
func TestACorruptRefusalRecordIsNotAnEmptyOne(t *testing.T) {
	for _, tc := range corruptRefusalCases {
		t.Run(tc.name, func(t *testing.T) {
			m := corruptRecordMailbox(t, tc.body)
			recordErr := m.RefusalRecordError()
			counts := m.RefusalCounts()

			if tc.wantErr {
				if recordErr == nil {
					t.Fatalf("record %s loaded with NO error, so the surface reports it "+
						"as an empty record rather than an unreadable one; counts=%v",
						tc.body, counts)
				}
				// The error must be the loadRefusals one and must name the
				// file, or an operator cannot tell which artifact to inspect.
				if !strings.Contains(recordErr.Error(), refusalsFile) {
					t.Fatalf("the error does not name %q, so it does not say which "+
						"artifact is corrupt: %v", refusalsFile, recordErr)
				}
				return
			}
			if recordErr != nil {
				t.Fatalf("record %s is valid but was reported UNKNOWN (%v), so the fix "+
					"became a refusal to read correct records", tc.body, recordErr)
			}
			got := map[string]int{}
			for cause, n := range counts {
				got[string(cause)] = n
			}
			if len(got) != len(tc.wantCounts) {
				t.Fatalf("counts = %v, want %v", got, tc.wantCounts)
			}
			for cause, want := range tc.wantCounts {
				if got[cause] != want {
					t.Fatalf("counts[%q] = %d, want %d (full: %v)",
						cause, got[cause], want, got)
				}
			}
		})
	}
}

// TestANegativeCountNamesTheCauseAndTheValue holds the error SENTENCE, because
// it is the only thing an operator reads. A generic "corrupt record" would hide
// which cause and which number were impossible.
func TestANegativeCountNamesTheCauseAndTheValue(t *testing.T) {
	m := corruptRecordMailbox(t, `{"sender_not_pinned": -3, "not_envelope": 2}`)
	err := m.RefusalRecordError()
	if err == nil {
		t.Fatalf("a negative count loaded with no error")
	}
	msg := err.Error()
	for _, want := range []string{"-3", "sender_not_pinned", "UNKNOWN"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("the error does not mention %q, so the operator cannot tell what "+
				"is corrupt: %v", want, msg)
		}
	}
}

// TestANullRecordIsNamedAsNull holds the second collapse's own sentence. `null`
// and `{}` both produce an empty map, so the error has to say which body it saw
// or the two remain indistinguishable in the log.
func TestANullRecordIsNamedAsNull(t *testing.T) {
	m := corruptRecordMailbox(t, `null`)
	err := m.RefusalRecordError()
	if err == nil {
		t.Fatalf("a `null` record loaded with no error, identical to `{}`")
	}
	if !strings.Contains(err.Error(), "null") {
		t.Fatalf("the error does not say the body was null: %v", err)
	}
}

// TestThePreFixTreeReportedBothCorruptShapesAsEmpty is the by-value control.
//
// It pins the pre-fix blob by literal sha, proves that blob carries the defect
// (the `if v > 0` filter and no nil guard), then re-runs THE GUARD against that
// blob under `go test -overlay`. A guard that passes there is vacuous.
func TestThePreFixTreeReportedBothCorruptShapesAsEmpty(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixRefusalsLoadSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixRefusalsLoadSHA, err)
	}
	source := string(out)

	// Aimed at the right artifact: the silent filter, and no nil guard.
	if !strings.Contains(source, "if v > 0 {") {
		t.Fatalf("the pinned blob does not carry the `if v > 0` filter the control "+
			"is aimed at. blob=%s", preFixRefusalsLoadSHA)
	}
	if strings.Contains(source, "raw == nil") {
		t.Fatalf("the pinned blob already guards a nil record, so it is not the "+
			"pre-fix source. blob=%s", preFixRefusalsLoadSHA)
	}
	if strings.Contains(source, "if v < 0 {") {
		t.Fatalf("the pinned blob already rejects negative counts, so it is not the "+
			"pre-fix source. blob=%s", preFixRefusalsLoadSHA)
	}
	// The guard must COMPILE against this blob. Every symbol it touches has to
	// be present -- but only the ones THIS FILE defines. A first draft listed
	// `RefusalCounts()`, which lives in mailbox.go and is never overlaid, so
	// the control failed on its own over-strict precondition before it ever
	// reached the pre-fix code. Caught by running it.
	for _, sym := range []string{
		"func (m *Mailbox) loadRefusals() error {",
		"const refusalsFile",
		"func (m *Mailbox) RefusalRecordError() error {",
		"func (m *Mailbox) writeRefusals(",
	} {
		if !strings.Contains(source, sym) {
			t.Fatalf("the pinned blob lacks %q, so the guard would not compile under "+
				"overlay and the control would measure nothing. blob=%s",
				sym, preFixRefusalsLoadSHA)
		}
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "refusals_persist.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix refusals_persist.go: %v", err)
	}

	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "refusals_persist.go"): replacement,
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
		"-run", "^"+refusalsLoadGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	// It must fail on the guard's OWN assertion. A build error would make it
	// measure nothing.
	for _, buildErr := range []string{
		"build failed", "cannot use", "undefined:", "[build failed]",
	} {
		if strings.Contains(text, buildErr) {
			t.Fatalf("the control died of a BUILD error (%q), so it measured "+
				"nothing. output:\n%s", buildErr, text)
		}
	}
	if !strings.Contains(text, "FAIL") {
		t.Fatalf("the control failed without a test failure, so it measured "+
			"nothing. output:\n%s", text)
	}
}
