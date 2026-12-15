package main

// Coverage: the roadmap's DoS-caps clause names two test files as policing all
// nine cap fields; the two files between them reference eight of the nine.
//
// # WHAT WAS MEASURED
//
// ROADMAP-PRODUCTION.md, §10 "done" list, at c531180 (2026-12-15):
//
//     ... **DoS caps on the channel box** (9 `Max*` fields — MaxLines,
//     MaxPollBytes, MaxRooms, MaxPresence, MaxDataLen, MaxSenderLen,
//     MaxAddrLen, MaxNameLen, MaxSaveEvery — with **63** selector references
//     to those fields in the non-test Go of `internal/channel/`, and
//     `doscost_test.go` + `load_caps_test.go` policing them) ...
//
// Measured over the two named files in internal/channel/:
//
//     doscost_test.go   4 caps   MaxAddrLen, MaxDataLen, MaxLines, MaxPresence
//     load_caps_test.go 6 caps   MaxDataLen, MaxLines, MaxNameLen, MaxPollBytes,
//                                MaxRooms, MaxSenderLen
//     union             8 caps   MaxSaveEvery is in NEITHER
//
// MaxSaveEvery is policed, by internal/channel/channel_test.go
// (TestBoxSaveAmplificationGuard: "state file rewritten within MaxSaveEvery —
// I/O amplification guard broken"). The claim was true of the nine caps as a
// set and false of the two files it named; nothing read the sentence, so the
// census pin (which checks the 9-field count and the 63 selector references)
// could not see it.
//
// The guard below requires the union of cap names mentioned by the files the
// sentence names to cover every cap field channel.go declares.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const capsPolicingPreFixBlob = "8748b4cb7272c358a25ae0eece23fbf383ebe94f"

var (
	// one backticked *_test.go file name, e.g. `load_caps_test.go`
	policingFileRe = regexp.MustCompile("`([A-Za-z0-9_]+_test\\.go)`")
	// the clause, taken as the text between the reference figure and "policing them"
	policingClauseRe = regexp.MustCompile(`selector references to those fields in the non-test Go of ` + "`internal/channel/`" + `,\s*and\s+(.+?)\s+policing them\)`)
	// a cap field declaration in channel.go
	policingFieldRe = regexp.MustCompile(`^\s*(Max[A-Za-z0-9]+)\s+(int|time\.Duration)\s*$`)
)

func policingCapFields(t *testing.T) []string {
	t.Helper()
	src := readRepoFile(t, filepath.Join("internal", "channel", "channel.go"))
	var names []string
	for _, line := range strings.Split(src, "\n") {
		code := line
		if i := strings.Index(code, "//"); i >= 0 {
			code = code[:i]
		}
		m := policingFieldRe.FindStringSubmatch(code)
		if m == nil {
			continue
		}
		names = append(names, m[1])
	}
	return names
}

// policingNamedFiles returns the *_test.go names the sentence names before the
// words "policing them", in order, with duplicates dropped.
func policingNamedFiles(joined string) []string {
	m := policingClauseRe.FindStringSubmatch(joined)
	if m == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range policingFileRe.FindAllStringSubmatch(m[1], -1) {
		if seen[f[1]] {
			continue
		}
		seen[f[1]] = true
		out = append(out, f[1])
	}
	return out
}

func policingUncovered(t *testing.T, root string, files, caps []string) []string {
	t.Helper()
	held := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, "internal", "channel", f))
		if err != nil {
			t.Fatalf("the sentence names %s, which does not exist under internal/channel: %v", f, err)
		}
		body := string(b)
		for _, c := range caps {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(c) + `\b`).MatchString(body) {
				held[c] = true
			}
		}
	}
	var missing []string
	for _, c := range caps {
		if !held[c] {
			missing = append(missing, c)
		}
	}
	return missing
}

func TestTheRoadmapNamesATestFileForEveryCapItSaysIsPoliced(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	caps := policingCapFields(t)
	if len(caps) != 9 {
		t.Fatalf("channel.go declares %d cap fields, want 9: %v", len(caps), caps)
	}
	joined := roadmapJoined(t)
	files := policingNamedFiles(joined)
	if len(files) < 2 {
		t.Fatalf("the roadmap's policing clause names %d test file(s) (%v); the guard reads that clause", len(files), files)
	}
	missing := policingUncovered(t, root, files, caps)
	if len(missing) > 0 {
		t.Fatalf("the roadmap says %v police the caps, but no file of those mentions %v — name the file that does",
			files, missing)
	}
}

func TestTheCapsPolicingCensusSeesAnUnreferencedFile(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	caps := policingCapFields(t)
	// Anti-vacuity: dropping the file that holds MaxSaveEvery must expose it.
	missing := policingUncovered(t, root, []string{"doscost_test.go"}, caps)
	if len(missing) == 0 {
		t.Fatal("doscost_test.go alone covered every cap — the census is not reading the files")
	}
	if !strings.Contains(strings.Join(missing, " "), "MaxSaveEvery") {
		t.Fatalf("doscost_test.go alone is missing %v, which should include MaxSaveEvery", missing)
	}
}

func TestTheNamedFilesAreTrackedTestFiles(t *testing.T) {
	root := filepath.Dir(roadmapPath(t))
	for _, f := range policingNamedFiles(roadmapJoined(t)) {
		p := filepath.Join(root, "internal", "channel", f)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if fi.Size() == 0 {
			t.Fatalf("%s is empty", f)
		}
		if !strings.HasSuffix(f, "_test.go") {
			t.Fatalf("%s is not a test file", f)
		}
	}
}

func TestControlThePreFixPolicingClauseOmittedSaveEvery(t *testing.T) {
	pre := readBlob(t, capsPolicingPreFixBlob)
	joined := strings.Join(strings.Fields(pre), " ")
	files := policingNamedFiles(joined)
	if len(files) == 0 {
		t.Fatal("the pre-fix blob no longer carries a policing clause — the control reads the wrong text")
	}
	for _, f := range files {
		if f == "channel_test.go" {
			t.Fatalf("the pre-fix blob already names %s; the control measures nothing", f)
		}
	}
	root := filepath.Dir(roadmapPath(t))
	missing := policingUncovered(t, root, files, policingCapFields(t))
	if len(missing) == 0 {
		t.Fatalf("the pre-fix clause %v covered every cap on this tree; the guard could not have failed before the fix", files)
	}
	if !strings.Contains(strings.Join(missing, " "), "MaxSaveEvery") {
		t.Fatalf("the pre-fix clause is missing %v, expected MaxSaveEvery", missing)
	}
}
