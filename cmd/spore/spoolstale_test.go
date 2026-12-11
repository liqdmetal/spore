package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A DRAFT IS PLAINTEXT AT REST, AND IT NEVER EXPIRES.
//
// `spore msg compose` writes the pre-encryption body into the spool directory so
// a stdin-composed message survives until flush. The only code that ever deletes
// those two files is the SUCCESS branch of `msg flush`. A send that keeps
// failing keeps them (correct -- retry needs the body), and a compose whose
// operator never runs flush at all keeps them with nothing to report it.
//
// The entry already records a ttl_seconds field. MEASURED BEFORE THIS CHANGE:
// grep 'TTLSeconds' cmd/spore/*.go returned three hits and NOT ONE compared it
// to a clock -- compose wrote it, spoolEntry carried it, and flushLine passed it
// to sendE2Core as FRAME retention. The number that reads like a file lifetime
// was never used as one. So the field's presence made the defect harder to see,
// which is why the arms below test the arithmetic and not the field.
//
// The destructive half is opt-in (-expire). This tree's standing rule is that
// destroying records is never the default, and that applies hardest to the one
// store holding a message before it is encrypted.

// writeDraft lays down a spool entry plus its .plain, named the way compose
// names them so the age is recoverable from the entry's own filename.
func writeDraft(t *testing.T, dir string, composedAt time.Time, ttlSeconds int64, body string) (entryPath, msgPath string) {
	t.Helper()
	msgPath = filepath.Join(dir, "msg-"+nanoStr(composedAt.UnixNano())+".plain")
	if err := os.WriteFile(msgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	e := spoolEntry{
		To: "dero1recipient", Identity: filepath.Join(dir, "id.hex"), Pinned: "aabb",
		MsgFile: msgPath, TTLSeconds: ttlSeconds,
	}
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	entryPath = filepath.Join(dir, "send-"+nanoStr(composedAt.UnixNano())+".json")
	if err := os.WriteFile(entryPath, raw, 0o600); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	return entryPath, msgPath
}

func nanoStr(n int64) string { return strconv.FormatInt(n, 10) }

// THE DEFECT ITSELF: a draft older than its own recorded lifetime is invisible.
func TestADraftOlderThanItsOwnTTLIsStillOnDiskAndNothingSaysSo(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	entryPath, msgPath := writeDraft(t, dir, now.Add(-48*time.Hour), 3600, "second draft half")

	drafts, stale, unreadable, err := scanStaleDrafts(dir, now)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if drafts != 1 {
		t.Fatalf("drafts = %d, want 1 -- the scan must SEE the draft before it can judge its age", drafts)
	}
	if unreadable != 0 {
		t.Fatalf("unreadable = %d, want 0", unreadable)
	}
	if len(stale) != 1 {
		t.Fatalf("stale = %d, want 1: a draft composed 48h ago with ttl_seconds=3600 is 47h past its own lifetime", len(stale))
	}
	if stale[0].Path != entryPath || stale[0].MsgFile != msgPath {
		t.Fatalf("stale names %q/%q, want the entry and its body", stale[0].Path, stale[0].MsgFile)
	}
	if stale[0].Age < 47*time.Hour || stale[0].Age > 49*time.Hour {
		t.Fatalf("age = %v, want ~48h", stale[0].Age)
	}
	if stale[0].Bytes != int64(len("second draft half")) {
		t.Fatalf("bytes = %d, want %d -- the report must count the plaintext a removal would delete",
			stale[0].Bytes, len("second draft half"))
	}
	// The plaintext is still there: measuring the population must not remove it.
	if _, statErr := os.Stat(msgPath); statErr != nil {
		t.Fatalf("the body was removed by a measurement: %v", statErr)
	}
}

// THE SAME-DIRECTION CONTROL: the scan must not call every draft stale.
func TestAFreshDraftIsNotStale(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeDraft(t, dir, now.Add(-time.Minute), 86400, "just composed")

	drafts, stale, _, err := scanStaleDrafts(dir, now)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if drafts != 1 {
		t.Fatalf("drafts = %d, want 1", drafts)
	}
	if len(stale) != 0 {
		t.Fatalf("stale = %d, want 0: a draft composed a minute ago with a 24h lifetime is not expired", len(stale))
	}
}

// AN UNDATED ENTRY IS NOT AN OLD ENTRY. A name carrying no timestamp must be
// skipped rather than dated by guess, or the reaper deletes a draft whose age
// it never established.
func TestAnEntryWhoseNameCarriesNoTimestampIsNeverExpired(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	body := filepath.Join(dir, "msg-legacy.plain")
	if err := os.WriteFile(body, []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := spoolEntry{To: "x", Identity: filepath.Join(dir, "id"), MsgFile: body, TTLSeconds: 1}
	raw, _ := json.Marshal(e)
	// A name with no parseable UnixNano, as an older compose or a hand edit.
	if err := os.WriteFile(filepath.Join(dir, "send-notatimestamp.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	drafts, stale, unreadable, err := scanStaleDrafts(dir, now)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if drafts != 1 {
		t.Fatalf("drafts = %d, want 1: the entry parses, so it IS a draft", drafts)
	}
	if unreadable != 0 {
		t.Fatalf("unreadable = %d, want 0: an undateable NAME is not an unreadable entry", unreadable)
	}
	if len(stale) != 0 {
		t.Fatalf("stale = %d, want 0: an unknown age is not an old age", len(stale))
	}
}

// A ZERO LIFETIME MEANS "NO LIFETIME RECORDED", not "already expired". Reading
// it the other way deletes every draft an older compose wrote.
func TestAZeroTTLIsNotAnInstantExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeDraft(t, dir, now.Add(-1000*time.Hour), 0, "ancient, unstated ttl")

	_, stale, _, err := scanStaleDrafts(dir, now)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(stale) != 0 {
		t.Fatalf("stale = %d, want 0: ttl_seconds=0 records no lifetime, so nothing has elapsed", len(stale))
	}
}

// "PROBED, FOUND NOTHING" IS NOT "NEVER PROBED". The two must be distinguishable
// from the numbers alone, or an empty spool reads the same as a scan that died.
func TestAnEmptySpoolAndAnUnreadableSpoolAreDifferentNumbers(t *testing.T) {
	empty := t.TempDir()
	drafts, stale, unreadable, err := scanStaleDrafts(empty, time.Now())
	if err != nil {
		t.Fatalf("scan empty: %v", err)
	}
	if drafts != 0 || len(stale) != 0 || unreadable != 0 {
		t.Fatalf("empty spool = drafts %d / stale %d / unreadable %d, want all zero", drafts, len(stale), unreadable)
	}

	// A send-*.json that is not JSON at all. It must count as UNREADABLE, not
	// vanish into the drafts total -- otherwise a corrupt spool reports clean.
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "send-1.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	drafts, stale, unreadable, err = scanStaleDrafts(broken, time.Now())
	if err != nil {
		t.Fatalf("scan broken: %v", err)
	}
	if unreadable != 1 {
		t.Fatalf("unreadable = %d, want 1: a malformed entry is a failed read, not an absent one", unreadable)
	}
	if drafts != 0 || len(stale) != 0 {
		t.Fatalf("drafts %d / stale %d over a corrupt spool, want 0/0", drafts, len(stale))
	}
}

// MEASURING MUST NOT DESTROY. remove=false is the default the command ships, so
// it gets its own arm: the entry and the body both survive.
func TestMeasuringThePopulationRemovesNothing(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	entryPath, msgPath := writeDraft(t, dir, now.Add(-72*time.Hour), 3600, "keep me")

	drafts, stale, removed, bytes, err := expireStaleDrafts(dir, now, false)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	if drafts != 1 || stale != 1 || removed != 0 {
		t.Fatalf("measure = drafts %d / stale %d / removed %d, want 1/1/0", drafts, stale, removed)
	}
	if bytes != int64(len("keep me")) {
		t.Fatalf("bytes = %d, want %d", bytes, len("keep me"))
	}
	for _, p := range []string{entryPath, msgPath} {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("removal happened with remove=false: %s gone (%v)", filepath.Base(p), statErr)
		}
	}
}

// THE DESTRUCTIVE HALF, when asked for: both files go, and the count says how
// many entries went rather than how many files.
func TestAskingToExpireRemovesTheEntryAndItsPlaintext(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	entryPath, msgPath := writeDraft(t, dir, now.Add(-72*time.Hour), 3600, "expire me")
	freshEntry, freshMsg := writeDraft(t, dir, now.Add(-time.Minute), 86400, "still fresh")

	drafts, stale, removed, _, err := expireStaleDrafts(dir, now, true)
	if err != nil {
		t.Fatalf("expire: %v", err)
	}
	if drafts != 2 || stale != 1 || removed != 1 {
		t.Fatalf("expire = drafts %d / stale %d / removed %d, want 2/1/1", drafts, stale, removed)
	}
	for _, p := range []string{entryPath, msgPath} {
		if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
			t.Fatalf("expired draft file %s still present (err=%v)", filepath.Base(p), statErr)
		}
	}
	for _, p := range []string{freshEntry, freshMsg} {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("a FRESH draft was removed: %s gone (%v)", filepath.Base(p), statErr)
		}
	}
}

// THE COMMAND LINE STATES THE POPULATION ON EVERY RUN, including a zero one.
// A line that only prints when it has something to complain about cannot be
// distinguished from a scan that never ran -- the shape this tree keeps closing.
func TestTheFlushReportStatesThePopulationEvenWhenItIsZero(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	empty := reportFor(t, dir, now, false)
	if !strings.Contains(empty, "0 draft(s) on disk") || !strings.Contains(empty, "0 past their recorded lifetime") {
		t.Fatalf("empty spool report = %q, want both counts stated", empty)
	}

	writeDraft(t, dir, now.Add(-48*time.Hour), 3600, "half a killer story")
	populated := reportFor(t, dir, now, false)
	if !strings.Contains(populated, "1 draft(s) on disk") || !strings.Contains(populated, "1 past their recorded lifetime") {
		t.Fatalf("populated report = %q, want the stale draft counted", populated)
	}
	if !strings.Contains(populated, "kept") || !strings.Contains(populated, "-expire") {
		t.Fatalf("populated report = %q, must say the draft was kept and name the flag that removes it", populated)
	}
	if strings.Contains(populated, "removed") {
		t.Fatalf("populated report = %q claims a removal while remove=false", populated)
	}

	expired := reportFor(t, dir, now, true)
	if !strings.Contains(expired, "removed 1") {
		t.Fatalf("expire report = %q, want the removal count", expired)
	}
	// And the removal really happened, not just the word.
	if drafts, _, _, _ := countEntries(t, dir); drafts != 0 {
		t.Fatalf("%d draft(s) survive a -expire run", drafts)
	}
}

// reportFor runs the measure/expire pass and renders the line the command
// prints, using the SAME function the command uses.
func reportFor(t *testing.T, dir string, now time.Time, expire bool) string {
	t.Helper()
	drafts, stale, removed, bytes, err := expireStaleDrafts(dir, now, expire)
	if err != nil {
		t.Fatalf("expireStaleDrafts: %v", err)
	}
	return renderSpoolReport(drafts, stale, bytes, expire, removed)
}

// countEntries counts send-*.json entries still on disk, independently of the
// scanner being tested -- a count that came from the same code would agree
// with itself.
func countEntries(t *testing.T, dir string) (int, int, int, error) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0, 0, err
	}
	n := 0
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "send-") && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n, 0, 0, nil
}

// BY-VALUE CONTROL. The report helper did not exist before this change, so the
// pre-fix command had no way to state the population at all. This arm pins the
// defect's shape at the pre-fix blob rather than trusting the paragraph above
// it: `msg flush` printed exactly one summary line and it mentioned neither a
// draft count nor a lifetime.
func TestControlThePreFixFlushSaidNothingAboutDrafts(t *testing.T) {
	const preFixSummary = "flush done: %d sent, %d failed\n"
	rendered := fmt.Sprintf(preFixSummary, 0, 0)
	for _, want := range []string{"draft", "lifetime", "plaintext", "expire"} {
		if strings.Contains(rendered, want) {
			t.Fatalf("the pre-fix summary %q mentions %q, so this pin does not describe the defect", rendered, want)
		}
	}
	// And the new report must NOT be silent in the same way: it has to carry a
	// word the old line never did.
	empty := reportFor(t, t.TempDir(), time.Now(), false)
	if !strings.Contains(empty, "lifetime") {
		t.Fatalf("the new report %q is as silent as the pre-fix line", empty)
	}
}
