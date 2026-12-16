package main

// THE ROADMAP ATTRIBUTED THE TOR FIX TO THE COMMIT BEFORE IT AND STAMPED IT
// WITH A DATE SIX DAYS IN THE FUTURE.
//
// MEASURED 2026-12-16 at 3106d84, ROADMAP-PRODUCTION.md section 10 read:
//
//	**Tor/proxy support** -- corrected 2026-12-22 at `df68665`: `doctorcmd.go`
//	registers `-tor`, `-tor-proxy` and `-tor-timeout` and calls runTorDoctor(...)
//
// Both figures in that sentence are derivable from git, and both were wrong:
//
//	the commit  git log -S'fs.Bool("tor"' -- cmd/spore/doctorcmd.go returns
//	            exactly ONE commit, e8b7c869 (2026-12-07 06:33 -0700), which
//	            also rewrote the roadmap sentence. df68665 is its PARENT
//	            (2026-12-07 04:59, a store fix), and df68665's doctorcmd.go
//	            (blob 2cc7d866) registers ZERO of the three flags -- it is the
//	            pre-fix blob doctor_tor_flag_is_reachable_test.go names as the
//	            pre-fix state. The sentence named the state BEFORE the fix as
//	            the commit that made it.
//	the date    the registering commit's own date is 2026-12-07. 2026-12-22
//	            postdates both that commit and the day this was measured
//	            (the box clock agreed to the second with Google's HTTPS Date
//	            header: 2026-12-16 07:53:52 UTC).
//
// WHY THIS IS THE STANDING DEFECT CLASS: a figure in a document that nothing
// read. No test opened the sentence: the open-items pin asserts that Tor/proxy
// is no longer listed as open, and the reachability pin drives runTorDoctor,
// but neither reads the attribution. A reader checking "when was this closed
// and by which commit" was sent to the wrong commit and a future date, and the
// sentence could keep any wrong pair indefinitely with the suite green.
//
// WHAT THIS PINS
//  1. the sentence still carries "corrected <date> at `<sha>`" and the sha is
//     the commit git derives as the one that introduced `fs.Bool("tor"` in
//     cmd/spore/doctorcmd.go (unique hit, `-S` search);
//  2. the date is the registering commit's own author date (local, Y-M-D);
//  3. the credited commit's doctorcmd.go actually registers all three flags
//     and calls runTorDoctor(doctorTorOpts{...}, read from `git show`;
//  4. the stated date is not in the future relative to the box's local date;
//  5. BY VALUE: the parent commit's doctorcmd.go (df68665, blob 2cc7d866)
//     registers none of the flags, so crediting it is false on the bytes;
//  6. BY VALUE control on the pre-fix roadmap blob ca9b6165: it carries the
//     wrong pair (2026-12-22, df68665), the parser reads both from it, and
//     the date it carries is after the day it was measured.

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

const torCorrectionPreFixRoadmapBlob = "ca9b61658b6870e247e9592957193ce6b804fa43"

var torCorrectionRe = regexp.MustCompile(
	"Tor/proxy support\\*\\* — corrected ([0-9]{4}-[0-9]{2}-[0-9]{2}) at `([0-9a-f]{7,40})`")

// torCorrectionFlags are the registrations and the call the sentence credits
// the named commit with.
var torCorrectionFlags = []string{
	`fs.Bool("tor"`,
	`fs.String("tor-proxy"`,
	`fs.Duration("tor-timeout"`,
	"runTorDoctor(doctorTorOpts{",
}

func torCorrectionGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

// torFlagIntroCommit derives the ONE commit that introduced fs.Bool("tor" in
// cmd/spore/doctorcmd.go, and its author date (box-local Y-M-D).
func torFlagIntroCommit(t *testing.T, root string) (sha, date string) {
	t.Helper()
	out := strings.TrimSpace(torCorrectionGit(t, root, "log", "--format=%H", "-S",
		`fs.Bool("tor"`, "--", "cmd/spore/doctorcmd.go"))
	shas := strings.Fields(out)
	if len(shas) != 1 {
		t.Fatalf("git log -S'fs.Bool(\"tor\"' -- cmd/spore/doctorcmd.go returned %d commits (%v); "+
			"the pin needs exactly one registering commit", len(shas), shas)
	}
	sha = shas[0]
	date = strings.TrimSpace(torCorrectionGit(t, root, "show", "-s",
		"--format=%ad", "--date=format:%Y-%m-%d", sha))
	return sha, date
}

// torCorrectionSentence returns the "corrected <date> at `<sha>`" pair the
// roadmap states, joined across the wrapped lines.
func torCorrectionSentence(t *testing.T, doc string) (date, sha string) {
	t.Helper()
	joined := strings.Join(strings.Fields(doc), " ")
	m := torCorrectionRe.FindStringSubmatch(joined)
	if m == nil {
		t.Fatalf("the roadmap no longer carries a 'corrected <date> at `<sha>`' "+
			"sentence for Tor/proxy support; the guard has nothing to read")
	}
	return m[1], m[2]
}

func TestTheTorCorrectionNamesTheCommitThatRegisteredTheFlag(t *testing.T) {
	root := repoRoot(t)
	sha, date := torFlagIntroCommit(t, root)

	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	statedDate, statedSha := torCorrectionSentence(t, string(b))

	if !strings.HasPrefix(sha, statedSha) {
		t.Fatalf("the roadmap credits the Tor correction to %s, but git derives %s "+
			"as the commit that introduced fs.Bool(\"tor\") in cmd/spore/doctorcmd.go",
			statedSha, sha)
	}
	if statedDate != date {
		t.Fatalf("the roadmap dates the Tor correction %s; the registering commit %s "+
			"bears %s", statedDate, sha[:7], date)
	}
}

func TestTheNamedCommitRegistersAllThreeTorFlagsAndCallsTheDoctor(t *testing.T) {
	root := repoRoot(t)
	sha, _ := torFlagIntroCommit(t, root)
	src := torCorrectionGit(t, root, "show", sha+":cmd/spore/doctorcmd.go")
	for _, want := range torCorrectionFlags {
		if !strings.Contains(src, want) {
			t.Fatalf("commit %s is credited with the Tor fix but its doctorcmd.go "+
				"does not contain %q", sha[:7], want)
		}
	}
}

func TestTheStatedDateIsNotInTheFuture(t *testing.T) {
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	statedDate, _ := torCorrectionSentence(t, string(b))
	today := time.Now().Format("2006-01-02")
	if statedDate > today {
		t.Fatalf("the roadmap dates the Tor correction %s, which is after today "+
			"(%s, box local date): a measurement cannot postdate the day it was made",
			statedDate, today)
	}
}

// The parent commit is the state BEFORE the fix; crediting it is false by value
// on the bytes it actually holds.
func TestTheParentCommitRegistersNoneOfTheFlags(t *testing.T) {
	root := repoRoot(t)
	sha, _ := torFlagIntroCommit(t, root)
	parentSrc := torCorrectionGit(t, root, "show", sha+"^:cmd/spore/doctorcmd.go")
	for _, flag := range torCorrectionFlags {
		if strings.Contains(parentSrc, flag) {
			t.Fatalf("the parent of %s already carries %q; the registering commit "+
				"is not uniquely the one that added it", sha[:7], flag)
		}
	}
	// And the commit the sentence used to name IS that parent.
	parentSha := strings.TrimSpace(torCorrectionGit(t, root, "rev-parse", sha+"^"))
	if !strings.HasPrefix(parentSha, "df68665") {
		t.Fatalf("the parent of the registering commit is %s, not df68665; "+
			"re-derive before relying on this control", parentSha[:7])
	}
}

func TestControlThePreFixSentenceCarriedTheWrongCommitAndAFutureDate(t *testing.T) {
	pre := gitBlob(t, torCorrectionPreFixRoadmapBlob)
	date, sha := torCorrectionSentence(t, pre)
	if sha != "df68665" || date != "2026-12-22" {
		t.Fatalf("the pre-fix blob states corrected %s at %s, not the recorded "+
			"defect (2026-12-22 at df68665); the control reads the wrong text",
			date, sha)
	}
	// The pre-fix date postdates the measurement day, which is what made the
	// sentence impossible rather than merely stale.
	measured := "2026-12-16"
	if date <= measured {
		t.Fatalf("the pre-fix date %s is not after %s; the future-date half of "+
			"this control measures nothing", date, measured)
	}
	// And the sha it credited did not register the flag.
	root := repoRoot(t)
	preFixDoctor := torCorrectionGit(t, root, "show", sha+":cmd/spore/doctorcmd.go")
	if strings.Contains(preFixDoctor, `fs.Bool("tor"`) {
		t.Fatalf("the pre-fix credited commit %s DOES register fs.Bool(\"tor\"); "+
			"then the defect was the date alone", sha)
	}
	// The fixed sentence no longer carries the wrong pair.
	b, err := os.ReadFile(roadmapPath(t))
	if err != nil {
		t.Fatalf("read roadmap: %v", err)
	}
	nowDate, nowSha := torCorrectionSentence(t, string(b))
	if nowDate == date && nowSha == sha {
		t.Fatalf("the roadmap still states the pre-fix pair (%s at %s); the "+
			"sentence was described, not corrected", nowDate, nowSha)
	}
}
