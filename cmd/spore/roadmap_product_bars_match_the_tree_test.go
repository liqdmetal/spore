package main

// The five product bars each carry a "today" parenthetical. A parenthetical is a
// MEASUREMENT claim, and §10 of this same document is where its answer lives.
//
// MEASURED 2026-11-28 at 3179d2b. §1 read:
//
//	1. ... cannot read, delete, or spend. (Today: false — C1/C2/C3 in the audit.)
//	2. You can prove a message came from the person you think it did.
//	   (Today: false — no sender authentication.)
//	4. The data-at-rest story matches the data-on-chain story.
//	   ("Messages rot" is currently falsified by `messages.log`.)
//
// while §10 said C1/C2 token gating, C3 SSRF allowlists, H1 sender
// authentication, and H5 "encrypted + TTL-trimmed message log" all shipped. Both
// halves were written by someone who believed them, eight sections apart.
//
// WHAT THIS TEST IS FOR: bar 2 and bar 4 are the ones a reader trusts MOST,
// because "false" sounds like the conservative answer. A stale "false" is not
// conservative -- it sends a reader to build sender authentication that exists
// and pin a bug that was fixed, and it makes the honest residuals (the gaps that
// DO remain) impossible to see among the stale ones.
//
// WHY IT MEASURES RATHER THAN GREPS THE DOC: the census asks the tree three
// questions and fails when §1 disagrees with the answer. It does not compare the
// sentence to a stored copy of itself -- that would only catch edits, not
// reality.
//
// THE RESIDUALS ARE KEPT. Correcting bar 2 must NOT claim sender authentication
// is finished: DERO still uses `NewRecvCodecLegacy` because its native payload
// encryption is the secrecy layer there, and no key-pinning can be enforced on
// that chain. That is an open item and stays written down.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roadmapProduction returns the repo root and the roadmap text.
func roadmapProduction(t *testing.T) (string, string) {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, "ROADMAP-PRODUCTION.md")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read roadmap: %v", err)
			}
			return dir, string(b)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("ROADMAP-PRODUCTION.md not found above the test's directory")
	return "", ""
}

// barLine returns the §1 bullet that opens with the given number.
func barLine(t *testing.T, doc, num string) string {
	t.Helper()
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), num+". **") {
			return line
		}
	}
	t.Fatalf("§1 no longer has a bar %s; a bar that cannot be found cannot be "+
		"checked", num)
	return ""
}

func readTree(t *testing.T, root string, rel ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{root}, rel...)...))
	if err != nil {
		t.Fatalf("read %v: %v", rel, err)
	}
	return string(b)
}

// ------------------------------------------------------------------ predicates

// senderAuthShips reports whether signed-envelope sender authentication is in the
// tree and wired into a production receive path.
func senderAuthShips(t *testing.T, root string) bool {
	t.Helper()
	secure := readTree(t, root, "internal", "secure", "secure.go")
	if !strings.Contains(secure, "ed25519.Verify") {
		return false
	}
	if !strings.Contains(secure, "ErrSig") {
		return false // verification exists but a failure does not refuse
	}
	codec := readTree(t, root, "internal", "secure", "codec.go")
	if !strings.Contains(codec, "func NewRecvCodec(") {
		return false
	}
	return true
}

// logRots reports whether the on-disk message log is encrypted AND trimmed.
func logRots(t *testing.T, root string) bool {
	t.Helper()
	log := readTree(t, root, "internal", "mailbox", "log.go")
	if !strings.Contains(log, "aead") {
		return false // not encrypted
	}
	if !strings.Contains(log, "DefaultLogTTL") {
		return false // no retention policy
	}
	callers := 0
	for _, rel := range [][]string{
		{"cmd", "spore", "mailboxcmd.go"},
		{"cmd", "spore", "mailboxhost.go"},
	} {
		if strings.Contains(readTree(t, root, rel...), "TrimLog(") {
			callers++
		}
	}
	return callers >= 1 // wired on the reap cadence, not merely available
}

// networkSurfaceIsGated reports whether a non-loopback bind is refused without an
// explicit opt-in, and whether the shipped default is loopback.
func networkSurfaceIsGated(t *testing.T, root string) bool {
	t.Helper()
	serve := readTree(t, root, "cmd", "spore", "serve.go")
	if !strings.Contains(serve, `"127.0.0.1:8099"`) {
		return false // the default is not loopback
	}
	return strings.Contains(serve, "CheckUnauthenticatedBind")
}

// deliveryWorksEveryChain reports whether bar 3's three named delivery bugs are
// actually fixed in the tree.
//
// WHY BAR 3 NEEDED ITS OWN PREDICATE. The census above covers bars 1, 2 and 4.
// Bar 3's §1 parenthetical said "Today: Solana receive broken past message #1;
// burn bricked; spore-peer rejects ~1.6% of bodies" while §10 of the SAME
// document recorded H2, H3 and H4 as shipped -- so the document contradicted
// itself in two places and no arm could see it. This is the same defect the
// other three bars were already guarded against, in the one bar nobody had
// listed.
//
// Each clause is checked against a production file, not a comment:
//
//	seq-keyed receive  -- inboxToIncoming must key TxID by m.Seq, which is what
//	                      makes message #2..N distinct from #1
//	burn un-bricked    -- chain.Watch must act on opts.AutoBurn, and the burn
//	                      bank tests must exist
//	framing by status  -- sporepeer must write the 0x00 status byte, i.e. it
//	                      frames by protocol rather than sniffing content
func deliveryWorksEveryChain(t *testing.T, root string) bool {
	t.Helper()
	solana := readTree(t, root, "internal", "solana", "solana.go")
	if !strings.Contains(solana, "sol-inbox-%d") {
		return false // no seq-keyed TxID: every message collides on one key
	}
	solanaTest := readTree(t, root, "internal", "solana", "solana_test.go")
	if !strings.Contains(solanaTest, "func TestWatchDeliversEverySolanaMessage(") {
		return false // nothing proves delivery past message #1
	}
	chainGo := readTree(t, root, "internal", "chain", "chain.go")
	if !strings.Contains(chainGo, "opts.AutoBurn") {
		return false // burn is not wired into the receive path
	}
	burnTest := readTree(t, root, "internal", "chain", "burn_test.go")
	if strings.Count(burnTest, "\nfunc Test") < 3 {
		return false // no bank-level burn coverage
	}
	peer := readTree(t, root, "internal", "peerstore", "sporepeer.go")
	if !strings.Contains(peer, "out = append(out, 0x00)") {
		return false // no status byte: still framing by content sniffing
	}
	return true
}

// --------------------------------------------------------------------- guards

// TestNoBarCallsShippedWorkFalse fails while a §1 parenthetical says a bar is
// unmet and the tree says it is met.
func TestNoBarCallsShippedWorkFalse(t *testing.T) {
	root, doc := roadmapProduction(t)

	cases := []struct {
		num, name string
		ships     func(*testing.T, string) bool
		// marker is the "today" phrasing that denies the shipped state.
		marker string
	}{
		{"1", "network surface ungated", networkSurfaceIsGated,
			"today: false"},
		{"2", "no sender authentication", senderAuthShips,
			"no sender authentication"},
		{"3", "delivery broken on live chains", deliveryWorksEveryChain,

			"solana receive broken past message #1"},
		{"4", "messages.log falsified rot", logRots,
			"currently falsified"},
	}

	for _, c := range cases {
		line := barLine(t, doc, c.num)
		low := strings.ToLower(line)
		if !strings.Contains(low, c.marker) {
			continue // the doc no longer makes this claim; nothing to check
		}
		if c.ships(t, root) {
			t.Errorf("§1 bar %s still says %q while the tree ships it:\n  %s\n\n"+
				"§10 of this same document records it as shipped. A stale "+
				"\"today: false\" is not the conservative answer -- it sends a "+
				"reader to build what exists and hides the residuals that are "+
				"real.", c.num, c.marker, line)
		}
	}
}

// ------------------------------------------------------------------- controls

// TestTheCensusCanSeeAShippedBar keeps the guard above from being vacuous: if the
// predicates could never report "ships", the guard would pass on a tree where
// nothing had shipped.
func TestTheCensusCanSeeAShippedBar(t *testing.T) {
	root, _ := roadmapProduction(t)
	if !senderAuthShips(t, root) {
		t.Fatalf("the sender-auth predicate reports absent, but internal/secure " +
			"verifies signatures on open -- the harness cannot see shipped work, " +
			"so the guard above proves nothing")
	}
	if !logRots(t, root) {
		t.Fatalf("the log-rot predicate reports absent on a tree whose log is " +
			"AEAD-sealed and trimmed")
	}
}

// TestANegativeControlCatchesThePreFixBar proves the guard fails BY VALUE on the
// sentence this change replaced. The fixture is the literal old text, because the
// document itself has been corrected.
func TestANegativeControlCatchesThePreFixBar(t *testing.T) {
	root, _ := roadmapProduction(t)

	const preFix = "2. **You can prove a message came from the person you think " +
		"it did.** (Today: false — no sender authentication.)"

	low := strings.ToLower(preFix)
	if !strings.Contains(low, "no sender authentication") {
		t.Fatalf("the fixture no longer carries the marker, so this control " +
			"tests nothing")
	}
	if !senderAuthShips(t, root) {
		t.Fatalf("the pre-fix sentence produced no offender on this tree " +
			"(sender auth is absent here), so the guard could not have failed " +
			"before the fix")
	}
}

// TestTheResidualsSurviveTheCorrection is the counter-control: a correction that
// claimed the bars are DONE would be the same defect pointing the other way.
// DERO's legacy receive path is a real, named gap and must stay written down.
func TestTheResidualsSurviveTheCorrection(t *testing.T) {
	root, doc := roadmapProduction(t)

	// The tree still has a legacy receive codec, used by a production command.
	main := readTree(t, root, "cmd", "spore", "main.go")
	if !strings.Contains(main, "NewRecvCodecLegacy") {
		t.Skip("the legacy receive path is gone from cmd/spore/main.go; if that " +
			"is true the DERO residual below no longer applies and this control " +
			"should be retired rather than made to pass")
	}

	// Therefore the document must still say what remains open on that path.
	low := strings.ToLower(doc)
	if !strings.Contains(low, "dero") {
		t.Fatalf("cmd/spore/main.go still uses NewRecvCodecLegacy for dero, but " +
			"the roadmap no longer mentions DERO at all -- the residual that " +
			"makes bar 2 honest has been deleted along with the stale claim")
	}
}
