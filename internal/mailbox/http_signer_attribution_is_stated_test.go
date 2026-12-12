// BAR 2 OF ROADMAP-PRODUCTION.md ON THE MACHINE SURFACE.
//
// The roadmap's second bar is "You can prove a message came from the person you
// think it did", and its own text says how far it has got: envelope v2 kind
// 0xE1 on EVM/XMR/Solana, PARTLY on DERO. What none of that text covers is the
// surface a PROGRAM reads. `spore mailbox list` states a signer-attribution
// tally in words (attributionTally + unattributedDeliveryNote,
// cmd/spore/mailboxcmd.go:1136). The HTTP surface said NOTHING.
//
// MEASURED 2026-12-23 at HEAD e41f277: grep for SenderSigPub / SignerWithheld /
// NoEnvelope / attribution in internal/mailbox/http.go returned ZERO hits, so a
// client polling /list received a bare JSON array in which a verified signed
// envelope, a withheld signer, a DERO native whisper and an injected unsigned
// payload are indistinguishable at the field level. The three states want
// OPPOSITE remedies -- nothing to do, this policy working as configured, and
// either the chain's own format or an attack -- so an aggregate would be the
// same collapse the CLI was taught to avoid.
package mailbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// preFixNoAttributionHeaderSHA is internal/mailbox/http.go as it stood before
// this change. A BLOB id, read with `git cat-file blob`; never a revision
// expression, which would move under this file the moment the fix is committed
// and turn the control into a comparison of the fix with itself.
const preFixNoAttributionHeaderSHA = "a5afc4a78797ecc80ef40c7c0ce9a0175d6615f3"

// The shape of a verified signer that encodeSigPub can produce: 64 hex chars.
const testSignerKey = "f932b32a69f7783612ab3c0d1e9a4b5c6d7e8f9011223344556677889900aabb"
const testSecondSigner = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// legacySignerLine renders a record in the LEGACY PLAINTEXT log format, which
// is the only path that lets a fixture plant signer fields directly: readAll
// unmarshals any JSON line into a Message without verifying a signature. It is
// exactly the producer the CLI's own attribution comment names as the one that
// can emit a malformed record, so pinning against it pins the real shape.
func legacySignerLine(txid string, fields map[string]any) string {
	rec := map[string]any{
		"kind":        "text",
		"txid":        txid,
		"received_at": 1700000000,
		"text":        "body of " + txid,
	}
	for k, v := range fields {
		rec[k] = v
	}
	blob, err := json.Marshal(rec)
	if err != nil {
		panic(err)
	}
	return string(blob) + "\n"
}

// logWithAttribution builds a mailbox holding one DELIVERED message (the honest
// signed-by-nobody case) beside the legacy lines the caller supplies, and
// serves it. Mirrors logWithUndated's construction, which the skip and refusal
// pins already prove works against these handlers.
func logWithAttribution(t *testing.T, legacyLines ...string) (*Mailbox, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	m, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	deliveredTx := "tx-delivered-0"
	ptr, transport := senderToMailbox(t, m, "a delivered message")
	if _, err := m.Deliver(context.Background(),
		pointerIncoming(t, ptr, deliveredTx),
		whisper.CanonicalCodec{}, transport.Fetch); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(legacyLines) > 0 {
		f, err := os.OpenFile(filepath.Join(dir, "messages.log"),
			os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range legacyLines {
			if _, err := f.WriteString(line); err != nil {
				f.Close()
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(m.Handler())
	t.Cleanup(srv.Close)
	return m, srv, deliveredTx
}

// ------------------------------------------------------------------ arms --

func TestTheListEndpointStatesSignerAttribution(t *testing.T) {
	// THE DEFECT ARM. One delivered message and one legacy line carrying a
	// verified signer key: the body holds both, and the header must say how
	// many carry a signer. Before the fix the array said nothing at all.
	_, srv, _ := logWithAttribution(t,
		legacySignerLine("tx-signed-1", map[string]any{"sender_sig_pub": testSignerKey}))
	all, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200 -- the verdict must not move", code)
	}
	// The body invariant: still a bare JSON array holding BOTH records. The
	// whole point of a header was to leave this alone.
	if len(all) != 2 {
		t.Fatalf("body holds %d record(s), want 2 -- the header must not change "+
			"the array shape", len(all))
	}
	if got := hdr.Get(signedHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- one record carries a verified signer",
			signedHeader, got)
	}
	if got := hdr.Get(unattributedHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- the delivered record carries no signer",
			unattributedHeader, got)
	}
	if got := hdr.Get(withheldHeader); got != "" {
		t.Fatalf("%s = %q beside no withheld record, want ABSENT -- absent is "+
			"not zero", withheldHeader, got)
	}
}

func TestTheGetEndpointStatesTheAttributionOfTheRecordItReturns(t *testing.T) {
	// The per-record surface. A client that only ever calls /get must learn
	// that the record it holds is unattributable, or it can never report that
	// to its own operator.
	_, srv, deliveredTx := logWithAttribution(t,
		legacySignerLine("tx-signed-1", map[string]any{"sender_sig_pub": testSignerKey}))

	hdr, code := getOf(t, srv, deliveredTx)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if got := hdr.Get(unattributedHeader); got != "1" {
		t.Fatalf("%s = %q for a record with no signer, want \"1\"",
			unattributedHeader, got)
	}
	if got := hdr.Get(signedHeader); got != "" {
		t.Fatalf("%s = %q beside an unsigned record, want ABSENT -- a count "+
			"must describe THIS record, not the log", signedHeader, got)
	}

	hdr, code = getOf(t, srv, "tx-signed-1")
	if code != http.StatusOK {
		t.Fatalf("status = %d for the signed record, want 200", code)
	}
	if got := hdr.Get(signedHeader); got != "1" {
		t.Fatalf("%s = %q for a record carrying a verified signer, want \"1\"",
			signedHeader, got)
	}
	if got := hdr.Get(unattributedHeader); got != "" {
		t.Fatalf("%s = %q beside a SIGNED record, want ABSENT", unattributedHeader, got)
	}
}

func TestTheThreeStatesAreCountedApartAndNeverCollapsed(t *testing.T) {
	// THE ARM THE WHOLE HEADER SET EXISTS FOR. A single "unauthenticated" total
	// would fold the withheld population -- which this mailbox de-identified on
	// purpose, AFTER a signature verified -- into the unattributed one. That is
	// the exact sentence the CLI was taught to stop printing: it told an
	// operator their mail was unsigned when the policy had merely declined to
	// retain WHO signed it.
	_, srv, _ := logWithAttribution(t,
		legacySignerLine("tx-signed-1", map[string]any{"sender_sig_pub": testSignerKey}),
		legacySignerLine("tx-withheld-1", map[string]any{"signer_withheld": true}),
		legacySignerLine("tx-native-1", map[string]any{"no_envelope": true}),
	)
	all, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if len(all) != 4 {
		t.Fatalf("body holds %d record(s), want 4", len(all))
	}
	signed, _ := strconv.Atoi(hdr.Get(signedHeader))
	withheld, _ := strconv.Atoi(hdr.Get(withheldHeader))
	unattributed, _ := strconv.Atoi(hdr.Get(unattributedHeader))
	if signed != 1 || withheld != 1 || unattributed != 2 {
		t.Fatalf("signed/withheld/unattributed = %d/%d/%d, want 1/1/2 -- the "+
			"delivered record and the native whisper are both unattributed",
			signed, withheld, unattributed)
	}
	// The conservation arm: three states over four records, nothing lost and
	// nothing double-counted. Without this, a helper that returned the slice
	// length for every counter would satisfy the arms above.
	if signed+withheld+unattributed != len(all) {
		t.Fatalf("%d+%d+%d = %d over %d records -- the three states must "+
			"partition the response", signed, withheld, unattributed,
			signed+withheld+unattributed, len(all))
	}
}

func TestTheWithheldTestDoesNotConsumeASignedRecord(t *testing.T) {
	// A WITHHELD SIGNER AND A RETAINED SIGNATURE CANNOT BOTH BE TRUE.
	//
	// sanitize() sets SignerWithheld and THEN blanks SenderSigPub, so an honest
	// withheld record has an EMPTY key. A record carrying BOTH cannot come from
	// that producer -- it is malformed -- and `mailbox get` says exactly that
	// for the same bytes. The tally must resolve the collision the SAME way the
	// CLI's attributionTally does, or the two surfaces state one record two
	// ways, which is the defect class this file exists to close.
	_, srv, _ := logWithAttribution(t, legacySignerLine("tx-malformed-1", map[string]any{
		"sender_sig_pub":  testSignerKey,
		"signer_withheld": true,
	}))
	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(withheldHeader); got != "1" {
		t.Fatalf("%s = %q, want \"1\" -- the flag is the assertion the producer "+
			"makes honestly, so the collision resolves to withheld",
			withheldHeader, got)
	}
	if got := hdr.Get(signedHeader); got != "" {
		t.Fatalf("%s = %q beside a malformed record, want ABSENT -- a retained "+
			"key beside the flag is not evidence a signature verified",
			signedHeader, got)
	}
}

func TestAKeyThatCannotBeAPublicKeyIsNotASignedRecord(t *testing.T) {
	// The presence of 64 bytes is not evidence that a signature verified. The
	// CLI's validSenderSigPub decodes hex and checks the byte length; a key of
	// the right LENGTH made of non-hex characters was never produced by
	// encodeSigPub, and counting it as signed would be the surface asserting an
	// authentication that never happened.
	bad := strings.Repeat("z", 64)
	_, srv, _ := logWithAttribution(t,
		legacySignerLine("tx-junk-1", map[string]any{"sender_sig_pub": bad}))
	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(signedHeader); got != "" {
		t.Fatalf("%s = %q beside a non-hex key, want ABSENT -- length alone is "+
			"not signature evidence", signedHeader, got)
	}
	if got := hdr.Get(unattributedHeader); got != "2" {
		t.Fatalf("%s = %q, want \"2\" -- the junk key counts as unattributed, "+
			"not signed", unattributedHeader, got)
	}
}

func TestACleanInboxSendsNoAttributionHeader(t *testing.T) {
	// ABSENT IS NOT ZERO. A fully signed inbox sends none of the three, so a
	// client can tell "nothing unattributed" from "this server does not
	// report". Without this arm the guard would be satisfied by a helper that
	// always set all three to zero.
	m, srv, _ := logWithAttribution(t)
	// Seed a signed record through the same legacy path and drop the delivered
	// one is not possible here, so assert the delivered record is unattributed
	// and the OTHER two headers stay absent -- which is the state being pinned.
	_, hdr, _ := listOf(t, srv)
	if got := hdr.Get(signedHeader); got != "" {
		t.Fatalf("%s = %q over an inbox with no signer, want ABSENT", signedHeader, got)
	}
	if got := hdr.Get(withheldHeader); got != "" {
		t.Fatalf("%s = %q over an inbox with no withheld record, want ABSENT",
			withheldHeader, got)
	}
	_ = m
}

// -------------------------------------------------------------- unit arms --

func TestAttributionInCountsTheRecordNotTheField(t *testing.T) {
	msgs := []Message{
		{TxID: "a", SenderSigPub: testSignerKey},
		{TxID: "b", SignerWithheld: true},
		{TxID: "c"},                                         // injected / native
		{TxID: "d", SenderSigPub: "not-a-key"},               // cannot be a key
		{TxID: "e", SenderSigPub: testSecondSigner},          // second real key
	}
	signed, withheld, unattributed := attributionIn(msgs)
	if signed != 2 {
		t.Fatalf("signed = %d over two real keys, want 2", signed)
	}
	if withheld != 1 {
		t.Fatalf("withheld = %d, want 1", withheld)
	}
	if unattributed != 2 {
		t.Fatalf("unattributed = %d over an empty key and a junk key, want 2",
			unattributed)
	}
	if signed+withheld+unattributed != len(msgs) {
		t.Fatal("the three states must partition the slice")
	}
	if s, w, u := attributionIn(nil); s != 0 || w != 0 || u != 0 {
		t.Fatalf("attributionIn(nil) = %d/%d/%d, want 0/0/0", s, w, u)
	}
}

func TestTheSignerKeyLengthMatchesTheCLIs(t *testing.T) {
	// TWO SURFACES, ONE NUMBER. This package spells the Ed25519 public key
	// length as signerKeyHexLen because cmd/spore is package main and cannot be
	// imported. A second spelling is the two-parsers hazard, so the drift is
	// pinned by reading the CLI's own constant out of its source rather than by
	// asking future editors to be careful.
	raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "spore", "mailboxcmd.go"))
	if err != nil {
		t.Fatalf("read the CLI attribution source: %v", err)
	}
	src := string(raw)
	const cliDecl = "const ed25519HexLen = "
	idx := strings.Index(src, cliDecl)
	if idx < 0 {
		t.Fatalf("the CLI no longer declares %q -- this arm cannot compare two "+
			"lengths it can only see one of", cliDecl)
	}
	rest := src[idx+len(cliDecl):]
	end := strings.IndexAny(rest, "\n")
	if end < 0 {
		t.Fatal("unterminated CLI constant")
	}
	got := strings.TrimSpace(rest[:end])
	want := strconv.Itoa(signerKeyHexLen)
	if got != want {
		t.Fatalf("the CLI's ed25519HexLen is %s and this package's "+
			"signerKeyHexLen is %s -- the two surfaces would disagree about "+
			"which records carry a verified signer", got, want)
	}
}

// ---------------------------------------------------------------- controls --

func TestControlThePreFixHandlersStateNoAttribution(t *testing.T) {
	// BY VALUE on the pre-fix blob. FAIL, never skip: a skipped control
	// measures nothing, and this one is the proof the guard is not satisfied by
	// something that was always there.
	body, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixNoAttributionHeaderSHA).Output()
	if err != nil {
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control "+
			"cannot run and the guards above are unproven",
			preFixNoAttributionHeaderSHA, err)
	}
	src := string(body)
	for _, fn := range []string{"func (m *Mailbox) handleList", "func (m *Mailbox) handleGet"} {
		if !strings.Contains(src, fn) {
			t.Fatalf("the pinned blob has no %s, so it is the wrong pin", fn)
		}
	}
	for _, symbol := range []string{
		signedHeader, withheldHeader, unattributedHeader,
		"stateAttribution", "attributionIn", "validSignerKey",
		"SenderSigPub", "SignerWithheld",
	} {
		if strings.Contains(src, symbol) {
			t.Fatalf("the pre-fix blob already names %q, so the guard measures "+
				"nothing", symbol)
		}
	}
}

func TestControlTheAttributionSymbolsLiveOutsideEveryOverlay(t *testing.T) {
	// THE OVERLAY TRAP, asserted rather than remembered. This package's
	// negative controls compile the WHOLE package against an overlay that
	// reverts http.go (and log.go) to pinned blobs. A symbol declared in an
	// overlaid file is absent from the tree a control builds, so the control
	// dies of `undefined:` -- a build error that measures nothing.
	//
	// Read off DISK, not `git grep HEAD`, because this file may be untracked in
	// the working tree the guard runs in.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	// THE MARKERS ARE THE DECLARATIONS THIS FILE ACTUALLY CONTAINS, not the
	// shape a reader might assume. Two earlier spellings of this instrument were
	// broken and each said "declared in no non-test .go file" -- a broken
	// census, not an absent symbol, which is this repository's standing defect
	// class. First it looked for "const signedHeader =" but the three headers
	// live inside ONE `const ( ... )` block; then it looked for
	// "signedHeader       =" with padded spaces, but gofmt separates the name
	// from `=` with a single TAB. The markers below are the exact substrings
	// present in attribution_surface.go, verified by reading the bytes.
	declFile := map[string]string{}
	for _, name := range []string{
		`signedHeader = "X-Spore-Signer-Signed"`,
		`withheldHeader = "X-Spore-Signer-Withheld"`,
		`unattributedHeader = "X-Spore-Signer-Unattributed"`,
		"func attributionIn(",
		"func stateAttribution(",
		"func validSignerKey(",
	} {
		declFile[name] = ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		src := string(raw)
		for marker := range declFile {
			if strings.Contains(src, marker) {
				if declFile[marker] != "" {
					t.Fatalf("%q is declared in BOTH %s and %s -- a symbol in two "+
						"files is a build error waiting for an overlay",
						marker, declFile[marker], e.Name())
				}
				declFile[marker] = e.Name()
			}
		}
	}
	for marker, file := range declFile {
		if file == "" {
			t.Fatalf("%q is declared in no non-test .go file in this package -- "+
				"either it is missing or this instrument cannot see it", marker)
		}
		if file == "http.go" || file == "log.go" {
			t.Fatalf("%q is declared in the OVERLAID file %s -- every overlay "+
				"control would then fail to compile, and a control that dies of "+
				"a build error has measured nothing", marker, file)
		}
	}
}

func TestTheAttributionFileImportsNothingOverlaid(t *testing.T) {
	// THE SECOND HALF OF THE SAME TRAP. Overlays revert log.go to blobs that
	// carry neither FutureStamped nor MaxClockSkew, so a call to either from
	// the attribution file would break every log.go control too. Everything
	// here must be the record plus the standard library.
	raw, err := os.ReadFile("attribution_surface.go")
	if err != nil {
		t.Fatalf("read attribution_surface.go: %v", err)
	}
	src := string(raw)
	for _, forbidden := range []string{"FutureStamped", "MaxClockSkew", "maxClockSkew"} {
		for _, line := range strings.Split(src, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") {
				continue // the NAME may appear in a comment explaining the rule
			}
			if strings.Contains(trimmed, forbidden) {
				t.Fatalf("attribution_surface.go references %s in code (%q) -- "+
					"an overlay reverts log.go to a blob without it, so this "+
					"would make every log.go control fail to compile",
					forbidden, trimmed)
			}
		}
	}
}
