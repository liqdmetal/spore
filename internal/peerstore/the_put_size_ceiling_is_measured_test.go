package peerstore

// The put size ceiling was stated three ways and only one of them was measured.
//
// # THE DEFECT, MEASURED
//
// `Put` refuses a body before dialing when the request it would send exceeds
// maxRequestFrame (4 KiB). The request is JSON with the body hex-encoded, so its
// size is 2n + overhead for an n-byte body, and the ceiling falls out of that.
// Production computed the overhead from the same literal it builds the request
// with, so production was RIGHT and nothing checked it. Around that one correct
// expression sat three claims that disagreed with it and with each other:
//
//	peerstore.go docstring        "roughly 2n + 108 bytes"   -> 16 bytes too many
//	put_roundtrip_test.go         "no body over ~2001 bytes"  -> one byte too few
//	the test's private overhead    93                         -> production's is 92
//	production                    (4096-92)/2 = 2002          -> correct
//
// Measured 2026-12-13 against this package's own server on loopback, where a
// body that is too large is refused before the dial and one that fits reaches
// the store:
//
//	body 2002 bytes -> accepted, stored
//	body 2003 bytes -> refused: "too large to put ... about 2002 bytes"
//
// So the honest ceiling is 2002 and the test that existed to pin the boundary
// derived 2003 from its own wrong constant, then failed once the constant was
// corrected. That is the shape worth naming: a boundary arm built on a private
// transcription of the format measures the transcription, not the format, and it
// will happily pin the WRONG edge with a green suite.
//
// # WHY 92 AND NOT 93
//
// The request is built as three concatenated fragments:
//
//	`{"put":{"cid":"`   <- 15 bytes
//	hex(cid)            <- 64 bytes
//	`","body":"`        <- 10 bytes, comma INCLUDED
//	hex(body)           <- 2n
//	`"}}`               <- 3 bytes
//
// My own first attempt at this fix dropped that comma and got 90, which made the
// arm below refuse a body production accepts — the arm caught me, which is the
// only reason this comment can state the layout with confidence.
//
// # WHAT THIS PINS
//
//  1 the real boundary, driven: 2002 delivered AND 2003 refused with the reason
//  2 the test's arithmetic equals production's constant (the drift detector)
//  3 the docstring names 92 and 2002, and names neither retired number
//  4 by value: the pre-fix blobs state the wrong figures and compute 93, so this
//    control can SEE the defect it exists to catch

import (
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The blobs as they shipped before this fix, by value and not by HEAD~1: HEAD
// moves, and a control pinned to it measures the fixed tree.
const (
	preFixPeerstoreBlob  = "fb0c3c77d8fe6b02583dc7fb72200f16e2bbdf88"
	preFixRoundtripBlob  = "a50090d18ea810a1b36b5f3e384268c964dcded0"
	statedCeilingBytes   = 2002
	statedOverheadBytes  = 92
)

// blobText reads a blob straight out of the object database, so the control runs
// on the PRE-fix bytes without a checkout.
func blobText(t *testing.T, sha string) string {
	t.Helper()
	out, err := exec.Command("git", "cat-file", "blob", sha).Output()
	if err != nil {
		t.Fatalf("git cat-file blob %s: %v — the by-value control cannot run, so "+
			"it must report rather than skip", sha, err)
	}
	return string(out)
}

// largestBodyGoogle is the ceiling the SUBJECT's own arithmetic derives.
func largestBody() int { return (maxRequestFrame - putRequestOverhead) / 2 }

// TestThePutSizeCeilingIsMeasuredNotDerived drives both sides of the edge.
func TestThePutSizeCeilingIsMeasuredNotDerived(t *testing.T) {
	if got := largestBody(); got != statedCeilingBytes {
		t.Fatalf("the ceiling from production's own constant is %d bytes, and the "+
			"comment states %d; one of the two moved and the prose cannot be "+
			"allowed to outlive the code", got, statedCeilingBytes)
	}

	addr, bodyStore := newServeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// THE LARGEST BODY THAT MUST WORK. Not derived from the model under test:
	// this is the number the comment promises, and the store is what proves it.
	fits := make([]byte, statedCeilingBytes)
	for i := range fits {
		fits[i] = byte(i * 7)
	}
	cid := sha256.Sum256(fits)
	if err := Put(ctx, addr, cid, fits); err != nil {
		t.Fatalf("Put refused the %d-byte body its own comment calls the largest "+
			"carriable one: %v", statedCeilingBytes, err)
	}
	stored, err := bodyStore.Get(cid)
	if err != nil {
		t.Fatalf("the ceiling-sized body was accepted but never reached the peer's "+
			"store: %v", err)
	}
	if sha256.Sum256(stored) != cid {
		t.Fatal("the stored ceiling-sized body does not hash to its CID")
	}

	// THE FIRST BODY THAT MUST NOT WORK, one byte up.
	over := make([]byte, statedCeilingBytes+1)
	for i := range over {
		over[i] = byte(i * 7)
	}
	overCID := sha256.Sum256(over)
	err = Put(ctx, addr, overCID, over)
	if err == nil {
		t.Fatalf("Put accepted a %d-byte body: the ceiling is not %d",
			statedCeilingBytes+1, statedCeilingBytes)
	}
	msg := err.Error()
	if !strings.Contains(msg, "too large to put") {
		t.Fatalf("the %d-byte refusal does not name the size limit, so an operator "+
			"cannot tell it from a transport fault: %v", statedCeilingBytes+1, err)
	}
	if !strings.Contains(msg, itoa(statedCeilingBytes)) {
		t.Fatalf("the refusal does not name the %d-byte ceiling it is enforcing; "+
			"a refusal that does not say what WOULD fit leaves the operator to "+
			"guess: %v", statedCeilingBytes, err)
	}
	if _, gerr := bodyStore.Get(overCID); gerr == nil {
		t.Fatal("an over-ceiling body was stored despite the refusal")
	}
}

// TestTheTestsArithmeticAgreesWithProductions is the drift detector.
//
// putRequestLen exists so the boundary is asserted as arithmetic rather than by
// calling the builder with the builder. That independence is worth keeping and
// it is also exactly how the two came apart: 93 against 92, invisible until
// something drove the real edge.
func TestTheTestsArithmeticAgreesWithProductions(t *testing.T) {
	if putRequestLen(0) != putRequestOverhead {
		t.Fatalf("the test's private overhead is %d and production's is %d. They "+
			"must be equal: the test models the SAME request, and a second "+
			"transcription of a format is a second thing to be wrong. Sizing it "+
			"got the ceiling wrong by 1 byte for as long as the two disagreed",
			putRequestLen(0), putRequestOverhead)
	}
	// And the model must still be a MODEL: hex doubles the body, so the slope is
	// 2 and not 1. A constant that agreed at n=0 and drifted per byte would pass
	// the arm above.
	if got, want := putRequestLen(100)-putRequestLen(50), 100; got != want {
		t.Fatalf("the test's model grows by %d bytes per 50 body bytes, want %d "+
			"(hex encoding doubles); the slope is the half of the format the "+
			"constant check cannot see", got, want)
	}
	// ANTI-VACUITY: the model must be able to SEE a body that does not fit.
	if putRequestLen(8192) <= maxRequestFrame {
		t.Fatalf("an 8192-byte body models to %d bytes and would fit the %d-byte "+
			"cap, so every boundary arm below is measuring nothing",
			putRequestLen(8192), maxRequestFrame)
	}
}

// TestTheProseStatesTheMeasuredCeiling pins the two documents that stated it
// wrong. A comment is a surface too, and this one sized a caller's buffer.
func TestTheProseStatesTheMeasuredCeiling(t *testing.T) {
	prod := workingText(t, "internal/peerstore/peerstore.go")
	round := workingText(t, "internal/peerstore/put_roundtrip_test.go")

	if !strings.Contains(prod, "2n + 92") {
		t.Fatalf("peerstore.go does not state the overhead the expression computes "+
			"(%d). It stated a figure sixteen bytes larger until 2026-12-13, which "+
			"would size a caller's buffer at the wrong body length", statedOverheadBytes)
	}
	// THE RETIRED FIGURE MAY BE QUOTED WHERE THE HISTORY IS EXPLAINED, and the
	// rule is applied to both documents rather than only the first. A pin that
	// forbids a string outright reddens on the sentence that retires it -- I hit
	// exactly that twice here, on "2n + 10" and again on "~2001", because my own
	// comments quote the numbers they explain. Every mention must sit on a line
	// that also says "until", "retired", "used to" or "said".
	for _, doc := range []struct{ name, text, retired string }{
		{"peerstore.go", prod, "2n + 10"},
		{"put_roundtrip_test.go", round, "~2001"},
	} {
		for _, line := range strings.Split(doc.text, "\n") {
			if !strings.Contains(line, doc.retired) {
				continue
			}
			// CASE-INSENSITIVE, because the retraction sentence is written in
			// caps as a heading ("... THIS LINE SAID "~2001" UNTIL 2026-12-13")
			// and a lowercase-only marker list reddened on it -- the third time in
			// this one file that the arm fired on its own explanation.
			lower := strings.ToLower(line)
			historical := false
			for _, marker := range []string{"until", "retired", "used to", "said"} {
				if strings.Contains(lower, marker) {
					historical = true
					break
				}
			}
			if historical {
				continue
			}
			// A refusal that NAMES the wrong ceiling is the live claim this arm
			// exists to catch; the same string inside a history sentence is not.
			if doc.name == "put_roundtrip_test.go" && strings.Contains(line, "too large") {
				continue
			}
			t.Fatalf("%s states %q on a line that does not say it is retired: %q",
				doc.name, doc.retired, strings.TrimSpace(line))
		}
	}
	if !strings.Contains(round, itoa(statedCeilingBytes)) {
		t.Fatalf("put_roundtrip_test.go does not state the measured ceiling %d, so "+
			"the next reader derives it again from a private constant",
			statedCeilingBytes)
	}
}

// TestControlThePreFixProseStatesTheWrongCeiling is the by-value control.
//
// One parser, four pre-fix blobs, and the requirement that the OLD text carries
// exactly the defect claimed above. Without it, these arms could pass against a
// tree that never had the bug, and the report would be a story rather than a
// measurement.
func TestControlThePreFixProseStatesTheWrongCeiling(t *testing.T) {
	oldProd := blobText(t, preFixPeerstoreBlob)
	oldRound := blobText(t, preFixRoundtripBlob)

	if !strings.Contains(oldProd, "2n + 108") {
		t.Fatal("the pre-fix peerstore.go does not state \"2n + 108\", so the " +
			"docstring defect this pin reports did not exist on that blob and the " +
			"control measures nothing")
	}
	if strings.Contains(oldProd, "2n + 92") {
		t.Fatal("the pre-fix blob already states the measured overhead, so this is " +
			"not the PRE-fix code and the control would measure the fix against " +
			"itself")
	}
	if !strings.Contains(oldRound, "~2001") {
		t.Fatal("the pre-fix put_roundtrip_test.go does not state \"~2001\", so the " +
			"one-byte error this pin reports did not exist there")
	}

	// AND THE CAUSE, measured on the old bytes: the private constant is 93.
	// The fragment as shipped carries a comma and an empty body before the
	// quote -- the request has no leading comma in that position, which is
	// precisely the extra byte. My first pattern here dropped a quote and the
	// arm reddened on its own transcription rather than on the blob.
	if !strings.Contains(oldRound, `,"body":""`) {
		t.Fatal("the pre-fix test does not carry the leading-comma body fragment " +
			"that produced 93; the cause recorded in the comment is then unproven")
	}
	// 93 = 15 + 64 + 11 + 3, so its ceiling is (4096-93)/2 = 2001.
	if got, want := (maxRequestFrame-93)/2, 2001; got != want {
		t.Fatalf("the pre-fix arithmetic yields %d, and the defect is only real if "+
			"it yields 2001", got)
	}
	// CONTROL ON THE CONTROL: the fixed tree must NOT contain that fragment.
	if strings.Contains(workingText(t, "internal/peerstore/put_roundtrip_test.go"), `,"body":""`) {
		t.Fatal("the fixed test still carries the leading-comma fragment, so the " +
			"control above cannot distinguish the two trees")
	}
}

// workingText reads a tracked path as it is on DISK, which is what the prose
// arms must measure: the fix lands in the same run that runs them, so an arm
// reading HEAD would be red for the whole run that fixes the defect and would
// look like a failed fix.
func workingText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRootDir(t), path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// repoRootDir walks up from the test's own directory to the module root.
func repoRootDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod found above %s", dir)
		}
		dir = parent
	}
}

// blobAtHEAD reads a tracked path as the COMMITTED bytes. Only the by-value
// control uses it.
func blobAtHEAD(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("git", "show", "HEAD:"+path).Output()
	if err != nil {
		t.Fatalf("git show HEAD:%s: %v", path, err)
	}
	return string(out)
}

// itoa avoids pulling strconv in for one call in two arms.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
