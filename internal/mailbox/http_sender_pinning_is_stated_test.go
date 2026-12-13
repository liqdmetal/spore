package mailbox

// THE MACHINE SURFACE COULD NOT SAY WHETHER SENDER PINNING WAS ENFORCING.
//
// Bar 2 of ROADMAP-PRODUCTION.md -- "You can prove a message came from the
// person you think it did" -- ends with a residual stated in words: "sender
// pinning ships UNARMED by default, so authenticity is attribution only until
// `-pin` is used". The CLI states it, twice over: armPins logs "sender pinning
// ARMED -- N key(s); mail signed by any other key will not decode", and the
// unpinned default announces NOT ARMED rather than staying silent, which was its
// own fixed defect (cmd/spore/unpinned_sender_auth_is_announced_test.go).
//
// MEASURED 2026-12-23 at HEAD 6a206c1, before this change: grep for Pinned /
// PinnedKeyCount / pin across every non-test .go file in this package returns
// ZERO hits. So a daemon started with no -pin and a daemon holding an armed
// allowlist served BYTE-IDENTICAL responses on /list and /get over the same
// inbox -- while the signers in that body mean OPPOSITE things in the two cases.
// Under a pin, an unpinned signer's mail was REFUSED before it became a record,
// so the signers present have been vetted and "from X" is an authentication.
// Unarmed, the same field is merely the key the envelope claimed.
//
// THREE STATES THE ARMS PIN APART:
//
//	handler never told a count           header ABSENT   (does not report)
//	told 0                               header "0"      (unarmed -- default)
//	told 3                               header "3"      (three distinct keys)
//
// ZERO IS STATED AND NOT OMITTED, which is the opposite of the neighbouring
// counters and the whole point: a count of zero RECORDS is nothing to report,
// while the ABSENCE of a pin list is the most consequential thing this surface
// can say about its own records. Omitting it would collapse "unarmed" into "does
// not report".
//
// AND NOT BEFORE THE TOKEN GATE. The count is the size of the operator's contact
// list, i.e. the who-talks-to-whom metadata a hosted mailbox promises not to
// expose, so one arm requires that an unauthenticated 401 carries no pin header.
// That is why the count travels on the request and is written inside
// handleList/handleGet rather than by the outer wrapper.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/whisper"
)

// pinStateGuardName names the guard the overlay control below re-runs BY NAME
// against an overlay tree, which is why it is a const.
const pinStateGuardName = "TestTheListStatesWhetherSenderPinningIsArmed"

// preFixPinSurfaceCallSHA is internal/mailbox/http.go as it stood before this
// change: it calls the attribution headers and knows nothing about pin state. A
// BLOB id read with `git cat-file blob`, never a revision expression, because
// "HEAD:" would become the fix the moment this landed.
const preFixPinSurfaceCallSHA = "47db4936b4c3db4dd588ee5b16fc9d76f3c7421b"

// pinTestToken is the bearer secret the gate arm arms HandlerToken with.
const pinTestToken = "pin-state-probe-token"

// pinnedWrap is the test's copy of what cmd/spore's statePinning does to a
// finished handler: put the accept-list size on the request context. Kept to the
// same single call so nothing client-visible can hide in the wrapper.
func pinnedWrap(next http.Handler, pinned int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(WithPinnedSenders(r.Context(), pinned)))
	})
}

// pinnedServers builds ONE inbox and three servers over its handler: unwrapped,
// wrapped with 0, wrapped with 3. One mailbox, three statements, so the arms
// compare statements rather than three different inboxes.
func pinnedServers(t *testing.T) (unwrapped, unarmed, armed *httptest.Server) {
	t.Helper()
	m, _, _ := logWithAttribution(t)
	mk := func(h http.Handler) *httptest.Server {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return s
	}
	return mk(m.Handler()), mk(pinnedWrap(m.Handler(), 0)), mk(pinnedWrap(m.Handler(), 3))
}

// ------------------------------------------------------------------ arms --

func TestTheListStatesWhetherSenderPinningIsArmed(t *testing.T) {
	unwrapped, unarmed, armed := pinnedServers(t)

	// (1) UNWRAPPED is the pre-change behaviour and must stay silent. This is
	// the arm that FAILS on the pre-fix tree for the reason it exists: there,
	// every one of the three responses below is header-less, so (2) and (3)
	// cannot be distinguished from (1).
	all, hdr, code := listOf(t, unwrapped)
	if code != http.StatusOK {
		t.Fatalf("unwrapped /list status = %d, want 200", code)
	}
	if len(all) != 1 {
		t.Fatalf("body holds %d record(s), want 1 -- a header must not change the array shape",
			len(all))
	}
	if got := hdr.Get(pinnedSendersHeader); got != "" {
		t.Fatalf("%s = %q on a handler nobody told a pin count, want ABSENT: a state "+
			"this surface cannot report must not be published as a value",
			pinnedSendersHeader, got)
	}

	// (2) THE UNARMED DEFAULT, stated as 0. The roadmap documents this state and
	// it is the one an operator most needs to see, because it silently
	// down-grades every "from X" the client renders.
	_, hdr0, code := listOf(t, unarmed)
	if code != http.StatusOK {
		t.Fatalf("unarmed /list status = %d, want 200", code)
	}
	if got := hdr0.Get(pinnedSendersHeader); got != "0" {
		t.Fatalf("%s = %q on an unarmed mailbox, want \"0\": sender pinning NOT ARMED "+
			"means any validly-signed envelope is accepted, so every signer in this "+
			"body is an ATTRIBUTION and not an authentication -- and absent-vs-zero "+
			"must not be the same response", pinnedSendersHeader, got)
	}

	// (3) AN ARMED ALLOWLIST, stated as its own size.
	_, hdr3, code := listOf(t, armed)
	if code != http.StatusOK {
		t.Fatalf("armed /list status = %d, want 200", code)
	}
	if got := hdr3.Get(pinnedSendersHeader); got != "3" {
		t.Fatalf("%s = %q on a mailbox with three pinned keys, want \"3\": an armed "+
			"allowlist means an unpinned signer's mail was REFUSED before it became a "+
			"record", pinnedSendersHeader, got)
	}

	// THE THREE STATES ARE THREE RESPONSES, not one state spelled three ways.
	if hdr.Get(pinnedSendersHeader) == hdr0.Get(pinnedSendersHeader) ||
		hdr0.Get(pinnedSendersHeader) == hdr3.Get(pinnedSendersHeader) {
		t.Fatalf("absent=%q unarmed=%q armed=%q -- two of the three states render "+
			"identically, so the collapse this header removes is still here",
			hdr.Get(pinnedSendersHeader), hdr0.Get(pinnedSendersHeader),
			hdr3.Get(pinnedSendersHeader))
	}
}

func TestTheGetEndpointStatesTheSamePinMode(t *testing.T) {
	// A client that only ever polls /get must not have to guess whether the
	// signer it is about to render was vetted against an allowlist.
	unwrapped, unarmed, armed := pinnedServers(t)
	id := "tx-delivered-0"

	hdr, code := getOf(t, unwrapped, id)
	if code != http.StatusOK {
		t.Fatalf("unwrapped /get status = %d, want 200", code)
	}
	if got := hdr.Get(pinnedSendersHeader); got != "" {
		t.Fatalf("%s = %q on an unwrapped /get, want ABSENT", pinnedSendersHeader, got)
	}

	hdr0, code := getOf(t, unarmed, id)
	if code != http.StatusOK {
		t.Fatalf("unarmed /get status = %d, want 200", code)
	}
	if got := hdr0.Get(pinnedSendersHeader); got != "0" {
		t.Fatalf("%s = %q on an unarmed /get, want \"0\"", pinnedSendersHeader, got)
	}

	hdr3, code := getOf(t, armed, id)
	if code != http.StatusOK {
		t.Fatalf("armed /get status = %d, want 200", code)
	}
	if got := hdr3.Get(pinnedSendersHeader); got != "3" {
		t.Fatalf("%s = %q on an armed /get, want \"3\"", pinnedSendersHeader, got)
	}

	// THE 404 PATH STATES IT TOO. A client asking for an id it believes should
	// be here learns why the mailbox is short in the same response.
	missHdr, missCode := getOf(t, armed, "tx-never-arrived")
	if missCode != http.StatusNotFound {
		t.Fatalf("/get for an absent id = %d, want 404 -- the verdict must not move",
			missCode)
	}
	if got := missHdr.Get(pinnedSendersHeader); got != "3" {
		t.Fatalf("%s = %q on the 404, want \"3\": an armed allowlist is the FIRST "+
			"thing that explains a missing message, since an unpinned sender's mail "+
			"never becomes a record at all", pinnedSendersHeader, got)
	}
}

func TestThePinCountIsNotStatedBeforeTheTokenGate(t *testing.T) {
	// The count is the size of the operator's contact list. A hosted mailbox
	// promises not to expose who talks to whom, so an unauthenticated prober
	// must not be able to measure how many contacts the operator has pinned --
	// which is exactly what an outer http.Handler wrapper setting the header
	// itself would have leaked on the gate's own 401.
	m, _, _ := logWithAttribution(t)
	srv := httptest.NewServer(pinnedWrap(m.HandlerToken(pinTestToken), 3))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/list")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tokenless /list status = %d, want 401 -- this arm measures the "+
			"gate, so a 200 here means it never ran", resp.StatusCode)
	}
	if got := resp.Header.Get(pinnedSendersHeader); got != "" {
		t.Fatalf("%s = %q on an UNAUTHENTICATED 401: the pin count is the size of "+
			"the operator's contact list, so stating it before the bearer gate hands "+
			"a prober the who-talks-to-whom fact the gate exists to protect",
			pinnedSendersHeader, got)
	}

	// PREMISE: the same server DOES state it once authorised, so the arm above
	// is not passing because the header is broken everywhere.
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+pinTestToken)
	ok, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("authorised /list status = %d, want 200", ok.StatusCode)
	}
	if got := ok.Header.Get(pinnedSendersHeader); got != "3" {
		t.Fatalf("%s = %q on an AUTHORISED /list, want \"3\" -- without this the arm "+
			"above passes on a header that is simply never written",
			pinnedSendersHeader, got)
	}
}

func TestThePinCountIsStatedOnlyOnTheReadSurfaces(t *testing.T) {
	// Scoped like every neighbouring header: a pin count on a stored BODY
	// describes nothing that response says, and a client pulling bytes should
	// not have to skip a field about the operator's contact list to reach them.
	m, _, _ := logWithAttribution(t)
	srv := httptest.NewServer(pinnedWrap(m.Handler(), 3))
	t.Cleanup(srv.Close)

	// A cid-shaped path that is not a stored body: the response is a refusal, and
	// whichever status it carries, it must not carry the pin count.
	cidPath := strings.Repeat("ab", 32)
	resp, err := http.Get(srv.URL + "/body/" + cidPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get(pinnedSendersHeader); got != "" {
		t.Fatalf("%s = %q on /body (%d): the header is scoped to the two read "+
			"surfaces a client evaluates \"this came from whom\" on",
			pinnedSendersHeader, got, resp.StatusCode)
	}

	// PREMISE: this handler IS wrapped with 3, so the silence above is scope and
	// not a wrapper that never ran.
	_, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("/list status = %d, want 200", code)
	}
	if got := hdr.Get(pinnedSendersHeader); got != "3" {
		t.Fatalf("/list = %q on the same wrapped handler, want \"3\" -- the /body arm "+
			"above would otherwise pass over a wrapper that does nothing",
			got)
	}
}

func TestTheCountIsReadOffTheCodecNotTheArguments(t *testing.T) {
	// THE LESSON armPins ALREADY CARRIES. Pin() writes into a map keyed by
	// canonical hex, so an operator who pinned one contact twice (hex once, raw
	// 32 bytes once) holds an accept list of ONE while their flag list has two
	// entries. The published figure must be the codec's, not len(flags).
	stub := pinCountStub{n: 1}
	if got := PinnedSendersOf(stub); got != 1 {
		t.Fatalf("PinnedSendersOf = %d for a codec stating 1, want 1", got)
	}
	// A CODEC THAT CANNOT ANSWER IS NOT THE UNARMED DEFAULT. whisper.CanonicalCodec
	// holds no pin list at all because it enforces nothing; reporting 0 for it
	// would answer a question it was never asked.
	if got := PinnedSendersOf(whisper.CanonicalCodec{}); got >= 0 {
		t.Fatalf("PinnedSendersOf(bare codec) = %d, want a NEGATIVE: a codec with no "+
			"accept list is not an empty one, and publishing 0 would state the "+
			"documented unarmed default about a surface where the question does not "+
			"apply", got)
	}
	// The negative must not reach a client as a header value.
	if got := pinnedWrapState(t, whisper.CanonicalCodec{}); got != "" {
		t.Fatalf("%s = %q for a codec that cannot state an accept list, want ABSENT",
			pinnedSendersHeader, got)
	}
}

// pinCountStub is a codec-shaped value that states an accept-list size. It needs
// no chain behaviour: PinnedSendersOf type-asserts and calls one method.
type pinCountStub struct{ n int }

func (p pinCountStub) PinnedKeyCount() int { return p.n }

// pinnedWrapState drives the wrapper with the count PinnedSendersOf derives from
// c, which is exactly what cmd/spore's statePinning receives, and returns what a
// client sees on /list.
func pinnedWrapState(t *testing.T, c interface{}) string {
	t.Helper()
	m, _, _ := logWithAttribution(t)
	pinned := PinnedSendersOf(c)
	var h http.Handler = m.Handler()
	if pinned >= 0 {
		h = pinnedWrap(h, pinned)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	_, hdr, code := listOf(t, srv)
	if code != http.StatusOK {
		t.Fatalf("/list status = %d, want 200", code)
	}
	return hdr.Get(pinnedSendersHeader)
}

// --------------------------------------------------------------- controls --

func TestControlThePreFixHandlerStatesNoPinMode(t *testing.T) {
	// BY VALUE on the pre-fix blob: FAIL, never skip. If this control cannot
	// read its own pin the arms above are unproven, not satisfied.
	out, err := exec.Command("git", "-C", "..", "cat-file", "blob",
		preFixPinSurfaceCallSHA).Output()
	if err != nil {
		t.Fatalf("pinned pre-fix blob %s unavailable (%v), so this control cannot "+
			"run and the guards above are unproven", preFixPinSurfaceCallSHA, err)
	}
	src := string(out)
	// It must be the right blob: the handler as it stood, not some other file.
	for _, marker := range []string{
		"func (m *Mailbox) handleList(",
		"func (m *Mailbox) handleGet(",
		"stateAttribution(w, msgs)",
	} {
		if !strings.Contains(src, marker) {
			t.Fatalf("the pinned blob does not carry %q, so it is the wrong pin", marker)
		}
	}
	// DECLARATIONS AND CALL SITES, not prose.
	for _, marker := range []string{"stateSenderPinning(", "pinnedSendersHeader"} {
		if strings.Contains(src, marker) {
			t.Fatalf("the pre-fix blob already carries %q, so the guard measures "+
				"nothing", marker)
		}
	}
}

func TestControlThePinGuardFailsOnThePreFixHandlerTree(t *testing.T) {
	// THE REAL CONTROL, and the reason pinStateGuardName exists: rebuild this
	// package with http.go reverted to the pre-fix blob and re-run THE GUARD BY
	// NAME. Nothing calls stateSenderPinning there, so no header is written and
	// the guard must fail on its OWN value assertion -- not on a build error,
	// which would measure nothing.
	//
	// pin_surface.go is NOT reverted, and that is deliberate: it declares
	// stateSenderPinning, which the reverted handler no longer calls, and an
	// unreferenced function is legal Go. This is the same shape the attribution
	// and retention surfaces use.
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "cat-file", "blob",
		preFixPinSurfaceCallSHA).Output()
	if err != nil {
		t.Fatalf("cannot read pinned pre-fix blob %s: %v", preFixPinSurfaceCallSHA, err)
	}
	work := t.TempDir()
	replacement := filepath.Join(work, "http.go")
	if err := os.WriteFile(replacement, out, 0o600); err != nil {
		t.Fatalf("write pre-fix http.go: %v", err)
	}
	pkgDir := filepath.Join(root, "internal", "mailbox")
	payload, err := json.Marshal(map[string]map[string]string{
		"Replace": {filepath.Join(pkgDir, "http.go"): replacement},
	})
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	overlayPath := filepath.Join(work, "overlay.json")
	if err := os.WriteFile(overlayPath, payload, 0o600); err != nil {
		t.Fatalf("write overlay: %v", err)
	}
	cmd := exec.Command("go", "test", "./internal/mailbox/",
		"-run", "^"+pinStateGuardName+"$", "-overlay", overlayPath, "-count=1")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	got, runErr := cmd.CombinedOutput()
	text := string(got)

	if runErr == nil {
		t.Fatalf("the pinned pre-fix tree PASSED the guard, so the guard measures "+
			"nothing. blob=%s output=%s", preFixPinSurfaceCallSHA, text)
	}
	// A BUILD ERROR IS NOT A VERDICT. The control only counts if the guard ran
	// and failed.
	if strings.Contains(text, "build failed") || strings.Contains(text, "cannot find") ||
		strings.Contains(text, "undefined:") {
		t.Fatalf("the overlay tree did not COMPILE, so this control measured nothing "+
			"rather than a red guard. blob=%s output=%s", preFixPinSurfaceCallSHA, text)
	}
	if !strings.Contains(text, "--- FAIL: "+pinStateGuardName) {
		t.Fatalf("the pre-fix tree failed for some other reason than the guard "+
			"itself; the control must watch %s go red. output=%s", pinStateGuardName, text)
	}
}

func TestControlTheContextKeyIsNotForgeable(t *testing.T) {
	// The count travels on the request context, so the key must not be reachable
	// from outside this package: an exported key would let any importer of this
	// package publish an arbitrary pin count on a mailbox that pins nothing.
	ctx := context.Background()
	if _, ok := pinnedSendersInContext(ctx); ok {
		t.Fatal("a bare context reports a pin count, so the absent state is " +
			"unreachable and the three-state header collapses to two")
	}
	if _, ok := pinnedSendersInContext(WithPinnedSenders(ctx, -1)); ok {
		t.Fatal("a NEGATIVE count is reported as a value; the unknown state must not " +
			"reach a client as a header")
	}
	if got, ok := pinnedSendersInContext(WithPinnedSenders(ctx, 0)); !ok || got != 0 {
		t.Fatalf("WithPinnedSenders(ctx, 0) reports (%d, %v), want (0, true): zero is "+
			"the documented unarmed default and must be stated", got, ok)
	}
}
