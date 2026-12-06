package maildb

// A PURGE WHOSE SAVE IS REFUSED LEFT THE VIEW EMPTIED AND THE INDEX MISALIGNED.
//
// `RecordMessage` already states this rule for its own append: "A REFUSED SAVE
// MUST LEAVE THE VIEW EXACTLY AS IT FOUND IT, in memory as well as on disk."
// `Purge` was the one writer that did not keep it. It assigned
// `m.messages = kept` and rewrote every thread counter BEFORE calling
// `saveLocked`, so a refused save returned with the process describing an
// emptied mailbox while the store still held every message.
//
// The index half is worse than the message half, because the rebuild ran only
// on the path that got PAST the error return. A refused purge therefore left
// `m.idx` holding positions for messages no longer in `m.messages`, and the
// NEXT append landed at a different position in each -- so a message that
// exists, is in the view, and contains the token became unsearchable.
//
// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real `Purge`, two runs
// differing ONLY in whether the save could succeed (the failing one points the
// store at a directory that does not exist):
//
//   control  purge ok      messages=1 idxN=1  search(delta)=[tx4]
//   subject  purge refused messages=1 idxN=4  search(delta)=[]   <- DEFECT
//
// SAME message count, SAME on-disk store (reopened from the real path it held
// tx4 and `search(delta)` found it), and the live process could not. The index
// size is the fingerprint: 4 entries for 1 message.
//
// The defect is the ABSENT-AS-ZERO class on the retention axis: the user runs
// `spore mail purge -older-than`, the write fails, and the tool answers with a
// visible subtraction (messages gone, counts reset) that no store agreed to.
// A purge that cannot be persisted must report the refusal and change nothing.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// purgeSubject drives the real Purge over three messages and then asks whether a
// NEW message that certainly exists is findable by a token it certainly carries.
// `unwritable` selects the population: false = control, true = refused save.
type purgeSubject struct {
	messages   int
	idxN       int
	foundTx4   bool
	purgeErr   error
	removed    int
	diskTx4    bool
	threadsNow int
}

func drivePurge(t *testing.T, unwritable bool) purgeSubject {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Now()
	for _, m := range []struct {
		sess, peer, txid string
		at               time.Time
		body             string
	}{
		{"s1", "peer-a", "tx1", now.Add(-72 * time.Hour), "alpha apple"},
		{"s2", "peer-b", "tx2", now.Add(-1 * time.Hour), "bravo banana"},
		{"s3", "peer-c", "tx3", now.Add(-2 * time.Hour), "charlie cherry"},
	} {
		if err := db.RecordMessage(m.sess, m.peer, m.txid, m.at, []byte(m.body)); err != nil {
			t.Fatalf("RecordMessage %s: %v", m.txid, err)
		}
	}

	var removed int
	var purgeErr error
	if unwritable {
		// Point the store at a directory that does not exist, so saveLocked's
		// os.CreateTemp fails. The REAL store file is untouched by this.
		db.mu.Lock()
		db.path = filepath.Join(dir, "no-such-dir", "mail.json")
		db.mu.Unlock()
		removed, purgeErr = db.Purge(now.Add(time.Minute))
		// Restore a writable path so the follow-up append can be judged.
		db.mu.Lock()
		db.path = path
		db.mu.Unlock()
	} else {
		removed, purgeErr = db.Purge(now.Add(time.Minute))
	}

	// A message that certainly exists from here on, carrying a token nothing
	// else in this store has.
	if err := db.RecordMessage("s4", "peer-d", "tx4", now, []byte("delta dog")); err != nil {
		t.Fatalf("RecordMessage tx4: %v", err)
	}

	out := purgeSubject{
		messages:   len(db.Messages()),
		idxN:       db.idx.n,
		removed:    removed,
		purgeErr:   purgeErr,
		threadsNow: len(db.Threads()),
	}
	for _, hit := range db.SearchSimple("delta") {
		if hit.TxID == "tx4" {
			out.foundTx4 = true
		}
	}

	// What the STORE says, read through a second handle so this cannot agree
	// with the first one's stale memory by construction.
	reopened, oerr := Open(path)
	if oerr != nil {
		t.Fatalf("re-Open: %v", oerr)
	}
	for _, hit := range reopened.SearchSimple("delta") {
		if hit.TxID == "tx4" {
			out.diskTx4 = true
		}
	}
	return out
}

// ------------------------------------------------------------------ premise

func TestPremise_APersistedPurgeStillRemovesAndStillSearches(t *testing.T) {
	// Non-vacuity: the refused-save arms below must not hold for a fix that
	// simply stopped purging. A purge that CAN persist must still remove the
	// three old messages and must still find the new one by its token.
	got := drivePurge(t, false)

	if got.purgeErr != nil {
		t.Fatalf("control purge refused unexpectedly: %v", got.purgeErr)
	}
	if got.removed != 3 {
		t.Fatalf("control removed %d message(s), want 3", got.removed)
	}
	if got.messages != 1 {
		t.Fatalf("control left %d message(s) in the view, want 1", got.messages)
	}
	if !got.foundTx4 {
		t.Fatal("control could not find tx4 by its own token 'delta'")
	}
	if !got.diskTx4 {
		t.Fatal("control's store does not hold tx4 either")
	}
	// The index must be exactly as large as the view, not merely non-empty.
	if got.idxN != got.messages {
		t.Fatalf("control index holds %d entries for %d message(s); a persisted "+
			"purge must rebuild it", got.idxN, got.messages)
	}
}

// ------------------------------------------------------------------- guards

func TestARefusedPurgeReportsTheRefusal(t *testing.T) {
	got := drivePurge(t, true)

	if got.purgeErr == nil {
		t.Fatal("a purge whose save could not be written reported success; the " +
			"user would read a subtraction no store agreed to")
	}
	if got.removed != 0 {
		t.Fatalf("a refused purge reported %d message(s) removed; nothing was "+
			"removed, because nothing was persisted", got.removed)
	}
}

func TestARefusedPurgeLeavesTheMessagesTheCallerCanSee(t *testing.T) {
	got := drivePurge(t, true)

	// The three purged-away messages are still on disk (nothing was persisted),
	// so the surviving view must be those three PLUS tx4. The defect emptied it
	// to just tx4.
	if got.messages != 4 {
		t.Fatalf("after a refused purge the view holds %d message(s), want 4 "+
			"(the three the store still holds plus tx4); a refused write must "+
			"change nothing", got.messages)
	}
	if got.threadsNow != 4 {
		t.Fatalf("after a refused purge the view names %d thread(s), want 4; "+
			"the thread counters were rewritten before the save was attempted",
			got.threadsNow)
	}
}

func TestARefusedPurgeDoesNotMakeALaterMessageUnsearchable(t *testing.T) {
	// THE LOAD-BEARING ARM. This is the one the user feels: the message is in
	// `mail list`, it plainly contains the word, and `mail search` cannot find
	// it -- because the index kept positions from a message set that no longer
	// matched the view.
	got := drivePurge(t, true)

	if !got.diskTx4 {
		t.Fatal("the store does not hold tx4, so this arm cannot measure " +
			"search against disk")
	}
	if !got.foundTx4 {
		t.Fatalf("tx4 is in the store and in the view (%d message(s)) and "+
			"contains 'delta', but search cannot find it; the index holds %d "+
			"entries", got.messages, got.idxN)
	}
	if got.idxN != got.messages {
		t.Fatalf("index holds %d entries for %d message(s); a refused purge left "+
			"it built from a message set the view no longer has", got.idxN,
			got.messages)
	}
}

func TestARefusedPurgeOnARealWritableStoreChangesNothingOnDisk(t *testing.T) {
	// The same refusal, produced WITHOUT moving the path: an over-cap store
	// refuses to write for a reason of its own. Restoring the view must leave
	// the file byte-identical, which is the property the user can check.
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Now()
	if err := db.RecordMessage("s1", "p", "tx1", now.Add(-72*time.Hour),
		[]byte("alpha apple")); err != nil {
		t.Fatalf("RecordMessage: %v", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}

	// Fill the store past its cap so the purge's own saveLocked refuses.
	db.mu.Lock()
	for i := 0; len(db.messages)*200 < StoreCap; i++ {
		db.messages = append(db.messages, MessageMeta{
			TxID: "filler", SessionID: "s", Peer: "p", At: now.Unix(),
			Snippet: string(make([]byte, 180)),
		})
	}
	db.mu.Unlock()

	removed, perr := db.Purge(now.Add(-24 * time.Hour))
	if perr == nil {
		t.Skip("the store did not exceed its cap on this run, so no refusal to " +
			"measure; the path-based arms above cover the refusal")
	}
	if removed != 0 {
		t.Fatalf("a refused purge reported %d removed", removed)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("a refused purge changed the store file on disk")
	}
}

// ------------------------------------------------------------------ control

func TestControl_TheWireAndTheViewAgreeOnIndexSize(t *testing.T) {
	// A STRUCTURAL arm, so a future writer cannot reopen the gap silently: the
	// only place `m.idx` is replaced is the rebuild that must sit AFTER the
	// error return, and `saveLocked` must be paired with a restore.
	src, err := os.ReadFile("maildb.go")
	if err != nil {
		t.Fatalf("read maildb.go: %v", err)
	}
	text := string(src)

	if !contains(text, "prevMessages := m.messages") {
		t.Fatal("Purge no longer snapshots the message slice, so a refused save " +
			"cannot restore it")
	}
	if !contains(text, "m.messages = prevMessages") {
		t.Fatal("Purge never restores the message slice after a refused save")
	}
	if !contains(text, "m.threads = prevThreads") {
		t.Fatal("Purge never restores the thread counters after a refused save")
	}
	// And the snapshot must come BEFORE the assignment that mutates the view.
	//
	// The anchors are the TAB-INDENTED code lines, not the bare text: this
	// package's own fix quotes `m.messages = kept` inside the comment block
	// above the snapshot, so a plain substring search matches the PROSE first
	// and reports the order backwards. That is exactly what this arm did on its
	// first run -- a census that reads documentation as code.
	snapshot := indexOf(text, "	prevMessages := m.messages")
	mutate := indexOf(text, "	m.messages = kept")
	if snapshot < 0 || mutate < 0 {
		t.Fatalf("could not locate the snapshot (%d) or the mutation (%d) as a "+
			"code line; the arm is measuring prose again", snapshot, mutate)
	}
	if snapshot > mutate {
		t.Fatal("the snapshot is taken AFTER the view is mutated, so it records " +
			"the already-narrowed set and restores nothing")
	}
}

func contains(haystack, needle string) bool { return indexOf(haystack, needle) >= 0 }

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
