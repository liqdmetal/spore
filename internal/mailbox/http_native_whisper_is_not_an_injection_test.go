package mailbox

// THE HEADER SAID HOW MANY RECORDS HAVE NO SIGNER AND NOT HOW MANY COULD NEVER
// HAVE ONE.
//
// Bar 1 of ROADMAP-PRODUCTION.md keeps one residual: a DERO native whisper is
// encrypted to the recipient by the wallet itself, so it carries no envelope,
// no signer, and no pin can ever cover it -- "the 'delete' half holds only
// where inbox records are signed". Bar 2 keeps the same residual from the other
// side: sender pinning "CANNOT cover non-envelope DERO mail".
//
// The CLI states that split per record (`printMessage`) and, since
// mailbox_note_names_both_populations, refuses to assert one cause for the
// aggregate: its note says a signer-less record is EITHER this chain's own
// native format OR an unsigned payload somebody injected, and the tally cannot
// tell you which. The machine surface went further backwards. `stateAttribution`
// publishes X-Spore-Signer-Unattributed and nothing else, so a dashboard polling
// /list learns "3 messages cannot be attributed" -- an accusation-shaped number
// -- when two of the three are provably the chain's own format and need no
// action at all.
//
// WHAT THIS PIN GUARDS. One more header states the subset of the unattributed
// count whose record CARRIES `no_envelope: true`: mail that could never have had
// a signer. The complement is deliberately NOT named, because `no_envelope`
// false is two states -- an envelope was present, and envelope-ness was never
// measured -- and Message.NoEnvelope's own doc comment promises a third field
// for the second (`EnvelopeUnstated`) that does not exist in this tree. Naming
// the complement "injected" would be the same one-counter-two-populations
// collapse this package keeps closing, one layer up.
//
// A HEADER, NOT A BODY CHANGE, for the reason every neighbour is: the body is a
// bare JSON array and every client decodes it into []Message.
//
// ABSENT IS NOT ZERO, as with the other three: a clean inbox sends none.

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// preFixNoEnvelopeHeaderSHA is internal/mailbox/attribution_surface.go as it
// stood before this change. A BLOB id, read with `git cat-file blob`, never a
// revision expression: "HEAD:" would become the fix the moment this lands.
const preFixNoEnvelopeHeaderSHA = "af0889454e84ce82949686ba7912a49deac41d49"

// The guard names the whole new surface, so the overlay control below can
// re-run it by name against a tree that lacks it.
const noEnvelopeGuardName = "TestTheUnattributedCountStatesHowMuchCouldNeverBeSigned"

func TestTheUnattributedCountStatesHowMuchCouldNeverBeSigned(t *testing.T) {
	// THE DEFECT ARM. One delivered record (no envelope fact measured), one
	// native whisper (a record that says it carries no envelope at all), and one
	// injected payload (a signer-less record that does not say that). All three
	// land in `unattributed`; only one of them is the chain's own format.
	_, srv, _ := logWithAttribution(t,
		legacySignerLine("tx-native-1", map[string]any{"no_envelope": true}),
		legacySignerLine("tx-injected-1", nil),
	)
	all, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200 -- the verdict must not move", code)
	}
	if len(all) != 3 {
		t.Fatalf("body holds %d record(s), want 3 -- a header must not change the array shape",
			len(all))
	}
	// The aggregate is UNCHANGED: all three still carry no verified signer.
	if got := hdr.Get(unattributedHeader); got != "3" {
		t.Fatalf("%s = %q, want \"3\" -- the split must not shrink the existing count",
			unattributedHeader, got)
	}
	// THE SPLIT. Exactly one record states it can never carry a signer.
	if got := hdr.Get(noEnvelopeHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- one of the three unattributed records is this "+
			"chain's own native format, and without this the surface calls it an "+
			"injection", noEnvelopeHeader, got)
	}
	// The subset invariant, stated so a helper returning a slice length for every
	// counter cannot satisfy the arm above.
	unattributed, _ := strconv.Atoi(hdr.Get(unattributedHeader))
	noEnv, _ := strconv.Atoi(hdr.Get(noEnvelopeHeader))
	if noEnv > unattributed {
		t.Fatalf("no-envelope=%d exceeds unattributed=%d -- the subset cannot be larger "+
			"than the set it is drawn from", noEnv, unattributed)
	}
	signed := hdr.Get(signedHeader)
	withheld := hdr.Get(withheldHeader)
	if signed != "" || withheld != "" {
		t.Fatalf("signed=%q withheld=%q beside records with neither, want both ABSENT",
			signed, withheld)
	}
}

func TestTheGetEndpointStatesTheSameSplitForOneRecord(t *testing.T) {
	// A client that only ever polls /get must be able to learn that the record it
	// holds is the chain's own format rather than an unsigned injection: the two
	// have opposite remedies and this is the per-record surface.
	_, srv, _ := logWithAttribution(t,
		legacySignerLine("tx-native-1", map[string]any{"no_envelope": true}),
		legacySignerLine("tx-injected-1", nil),
	)

	hdr, code := getOf(t, srv, "tx-native-1")
	if code != http.StatusOK {
		t.Fatalf("status = %d for the native record, want 200", code)
	}
	if got := hdr.Get(noEnvelopeHeader); got != "1" {
		t.Fatalf("%s = %q for a record that states it carries no envelope, want \"1\"",
			noEnvelopeHeader, got)
	}

	hdr, code = getOf(t, srv, "tx-injected-1")
	if code != http.StatusOK {
		t.Fatalf("status = %d for the injected record, want 200", code)
	}
	if got := hdr.Get(noEnvelopeHeader); got != "" {
		t.Fatalf("%s = %q for a record that does not state that it carries no envelope, "+
			"want ABSENT -- absent is not zero, and false is two states", noEnvelopeHeader, got)
	}
}

func TestASignedRecordIsNotCountedAsOneThatCouldNeverBeSigned(t *testing.T) {
	// no_envelope and a verified signer cannot both be honest: envelopeFacts
	// records that the payload was not an envelope, and a non-envelope payload
	// yields no signer key. A record carrying both is malformed, and counting it
	// into the "could never be signed" bucket would hide a signed record inside a
	// bucket whose entire meaning is that no signature can exist.
	_, srv, _ := logWithAttribution(t, legacySignerLine("tx-odd-1", map[string]any{
		"sender_sig_pub": testSignerKey,
		"no_envelope":    true,
	}))
	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(signedHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- the valid key still makes this a signed record",
			signedHeader, got)
	}
	if got := hdr.Get(noEnvelopeHeader); got != "" {
		t.Fatalf("%s = %q on a record carrying a verified signer, want ABSENT -- the "+
			"no-envelope count is about mail that could never be signed",
			noEnvelopeHeader, got)
	}
}

func TestAnInboxWithNoNativeRecordSendsNoEnvelopeHeader(t *testing.T) {
	// ABSENT IS NOT ZERO. Without this arm the guard is satisfied by a helper that
	// always sets the header, and a client could never tell "no native mail" from
	// "this server reports the field".
	_, srv, _ := logWithAttribution(t)
	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(noEnvelopeHeader); got != "" {
		t.Fatalf("%s = %q over an inbox holding no native-format record, want ABSENT",
			noEnvelopeHeader, got)
	}
	// ...while the aggregate for that same inbox is still stated, so the arm above
	// is about the new header and not about a handler that says nothing at all.
	if got := hdr.Get(unattributedHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- the delivered record is unattributed", unattributedHeader, got)
	}
}

func TestNoEnvelopeInCountsTheRecordNotTheField(t *testing.T) {
	msgs := []Message{
		{TxID: "native", NoEnvelope: true},
		{TxID: "injected"},
		{TxID: "signed-and-native", NoEnvelope: true, SenderSigPub: testSignerKey},
		{TxID: "withheld-and-native", NoEnvelope: true, SignerWithheld: true},
	}
	if got := noEnvelopeIn(msgs); got != 1 {
		t.Fatalf("noEnvelopeIn = %d, want 1 -- only the record that is BOTH unattributed "+
			"and states it carries no envelope belongs in this bucket", got)
	}
	if got := noEnvelopeIn(nil); got != 0 {
		t.Fatalf("noEnvelopeIn(nil) = %d, want 0", got)
	}
}

// ---------------------------------------------------------------- controls --
//
// THE THREE ERRORS THIS SECTION MADE BEFORE IT WAS RIGHT, all caught by
// running it:
//
//  1. The first census searched the pre-fix blob for the bare word "NoEnvelope"
//     and FOUND it -- in a comment ("grep for SenderSigPub / SignerWithheld /
//     NoEnvelope / attribution in internal/mailbox/http.go returned ZERO
//     hits"). Matching prose ABOUT a field is not matching a declaration, so
//     the control failed on a symbol that was never there. The markers below
//     are declarations with their exact value.
//  2. The second census asserted the new symbols were declared in
//     attribution_surface.go, which is not the file they live in.
//  3. noEnvelopeGuardName was declared and never used: the file claimed an
//     overlay control it did not have. A guard name with no control behind it
//     is a comment, not a test. The third control below is the one it was for.

// preFixNoEnvelopeCallSHA is internal/mailbox/http.go as it stood before this
// change: it calls the three-counter attribution surface and knows nothing of
// the fourth. A BLOB id, read with `git cat-file blob`.
const preFixNoEnvelopeCallSHA = "bffbe1d8a9bc7e948b9da488ad4f93859bef5572"

// overlayRe turns a control's own overlay map into the file names it reverts.
// The key is spelled two ways in this package -- filepath.Join(pkgDir, "x.go")
// and a bare string -- which puts a closing paren between the quote and the
// colon in the first form. The first spelling of this regex required the colon
// straight after the quote, so it matched NOTHING and this census refused to
// pass with zero overlays found. That refusal is the only reason the error
// surfaced; a census that quietly returned an empty set would have reported
// 'no file is reverted' and passed over every trap it exists to catch.
var overlayRe = regexp.MustCompile(`"([A-Za-z0-9_]+\.go)"\)?\s*:\s*replacement`)

// revertedFiles returns the files inside internal/mailbox that a `-overlay`
// control in this package reverts, read from each control's OWN source. A list
// kept by hand here would be a second spelling of the controls and could drift
// from them.
func revertedFiles(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, m := range overlayRe.FindAllStringSubmatch(string(raw), -1) {
			out[m[1]] = true
		}
	}
	return out
}

func TestControlThePreFixSurfaceStatesNoEnvelopeSplit(t *testing.T) {
	// BY VALUE on the pre-fix blob. FAIL, never skip: the split must be something
	// this change added, and a control that cannot read its own blob measures
	// nothing.
	body, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoEnvelopeHeaderSHA).Output()
	if err != nil {
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control cannot run "+
			"and the guards above are unproven", preFixNoEnvelopeHeaderSHA, err)
	}
	src := string(body)
	// It must be the right blob: the attribution surface as it stood, not some
	// other file that happens to be pinned here.
	for _, marker := range []string{"func stateAttribution(", "func attributionIn("} {
		if !strings.Contains(src, marker) {
			t.Fatalf("the pinned blob does not declare %q, so it is the wrong pin", marker)
		}
	}
	// DECLARATIONS, not prose.
	for _, marker := range []string{
		`noEnvelopeHeader = "X-Spore-Signer-NoEnvelope"`,
		"func noEnvelopeIn(",
		"func stateNativeFormat(",
	} {
		if strings.Contains(src, marker) {
			t.Fatalf("the pre-fix blob already declares %q, so the guard measures nothing",
				marker)
		}
	}
}

func TestControlTheSplitLivesOutsideEveryOverlay(t *testing.T) {
	// THE OVERLAY TRAP, asserted against the controls' OWN overlay maps.
	//
	// Controls in this package rebuild the WHOLE package against an overlay that
	// reverts one or more files to pinned blobs. A symbol declared in a reverted
	// file is absent from the tree such a control builds, so the control dies of
	// `undefined:` -- a build error that measures nothing. The trap is not
	// theoretical: this package already reverts http.go, mailbox.go, log.go,
	// scanhub.go, deliver_outcome.go and refusals_persist.go somewhere.
	//
	// Read off DISK, not `git grep HEAD`, because this file may be untracked in
	// the tree the guard runs in.
	reverted := revertedFiles(t)
	if len(reverted) == 0 {
		// A census that finds no overlay at all is a BROKEN CENSUS, not a package
		// with no controls -- this repository's standing defect class.
		t.Fatal("found no overlay Replace map in any _test.go of this package, so this " +
			"census is broken rather than satisfied")
	}
	markers := []string{
		`noEnvelopeHeader = "X-Spore-Signer-NoEnvelope"`,
		"func noEnvelopeIn(",
		"func stateNativeFormat(",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	for _, marker := range markers {
		declaredIn := ""
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") ||
				strings.HasSuffix(name, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if strings.Contains(string(raw), marker) {
				if declaredIn != "" {
					t.Fatalf("%q is declared in BOTH %s and %s -- a symbol in two files is a "+
						"build error waiting for an overlay", marker, declaredIn, name)
				}
				declaredIn = name
			}
		}
		if declaredIn == "" {
			t.Fatalf("%q is declared in no non-test .go file -- this arm would otherwise "+
				"pass over a symbol declared nowhere", marker)
		}
		if reverted[declaredIn] {
			t.Fatalf("%q is declared in %s, which a control in this package reverts: that "+
				"control would die of a build error instead of a verdict", marker, declaredIn)
		}
	}
}

func TestControlTheGuardFailsOnThePreFixHandlerTree(t *testing.T) {
	// THE REAL CONTROL, and the reason noEnvelopeGuardName exists: rebuild this
	// package with http.go reverted to the pre-fix blob and re-run THE GUARD by
	// name. Nothing calls stateNativeFormat there, so no header is written and
	// the guard must fail on its OWN value assertion -- not on a build error,
	// which would measure nothing.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no go.mod at repo root %s: %v", root, err)
	}
	body, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixNoEnvelopeCallSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix http.go blob %s: %v",
			preFixNoEnvelopeCallSHA, err)
	}
	source := string(body)
	// Aimed at the right artifact: the pre-fix handler still calls the
	// three-counter surface and knows nothing of the fourth.
	for _, marker := range []string{
		"stateAttribution(w, msgs)",
		"stateAttribution(w, []Message{*msg})",
	} {
		if !strings.Contains(source, marker) {
			t.Fatalf("the pinned blob does not call %q, so the control is aimed at the "+
				"wrong file. blob=%s", marker, preFixNoEnvelopeCallSHA)
		}
	}
	if strings.Contains(source, "stateNativeFormat") {
		t.Fatalf("the pinned blob already calls stateNativeFormat, so it postdates this "+
			"fix and cannot be a negative control. blob=%s", preFixNoEnvelopeCallSHA)
	}

	work := t.TempDir()
	replacement := filepath.Join(work, "http.go")
	if err := os.WriteFile(replacement, []byte(source), 0o600); err != nil {
		t.Fatalf("write pre-fix http.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	overlay := map[string]map[string]string{
		"Replace": {
			filepath.Join(pkgDir, "http.go"): replacement,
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
		"-run", "^"+noEnvelopeGuardName+"$", "-overlay", overlayPath)
	cmd.Dir = root
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)

	if runErr == nil {
		t.Fatalf("the control PASSED on the pre-fix handler tree, so the guard above is "+
			"vacuous. output:\n%s", text)
	}
	// The control must fail on the guard's OWN assertion.
	if !strings.Contains(text, `want "1" -- one of the three unattributed records`) {
		t.Fatalf("the control failed, but not on the guard's own assertion -- it measured "+
			"a build error rather than the defect. output:\n%s", text)
	}
}
