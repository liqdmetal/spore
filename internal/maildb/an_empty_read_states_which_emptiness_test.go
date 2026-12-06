package maildb

// A read that finds nothing must say WHICH nothing it found.
//
// THE DEFECT. `spore msg mail threads` and `spore msg mail search` over a store
// path that was never created returned rc 0, empty stdout and empty stderr --
// BYTE-IDENTICAL to the same command over a store that exists and holds
// nothing. MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real CLI:
//
//	store path never created   rc 0, stdout '', stderr ''
//	store created, empty       rc 0, stdout '', stderr ''
//
// The two populations have opposite remedies. "No store at this path" is a
// wrong -db path or a step that never ran; the next action is to point -db
// somewhere real. "The store exists and is empty" is a real answer about a real
// store; the next action is to wait for mail. `Open` cannot tell them apart on
// its own, because a missing file is not an error there -- it means "start
// fresh" -- so the distinction has to be RECORDED at open time or it is lost.
//
// This is the lane's standing absent-as-zero class carried to the READ axis: a
// store nobody ever wrote is not a store that was read and found quiet.
//
// THE THIRD POPULATION, kept apart on purpose. A store that holds data and whose
// read still matched nothing is neither of the two above: the QUERY is empty,
// not the store. Collapsing it into "empty" would send a user to check their
// store when the real answer is that their search term missed.

import (
	"os"
	"path/filepath"
	"testing"
)

// Existed reports the population directly, and it must be decided at Open.
func TestANeverCreatedStoreDoesNotReadAsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open on a fresh path must succeed: %v", err)
	}
	if db.Existed() {
		t.Fatalf("Existed() = true for a path that was never created; the store "+
			"file is absent, and reporting it as present makes an unwritten store "+
			"indistinguishable from one read and found quiet (path %s)", path)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Open must not create the file either; stat err = %v", err)
	}
	state := db.ReadState()
	if state.StoreExisted {
		t.Fatalf("ReadState.StoreExisted = true for a never-created store: %+v", state)
	}
	if !state.StoreIsEmpty() {
		t.Fatalf("a never-created store holds nothing, so StoreIsEmpty must be "+
			"true: %+v", state)
	}
}

// The control that makes the arm above non-vacuous: a store that IS written and
// then reopened reports Existed() true. Without this, `Existed()` could be
// hard-wired false and every arm above would still pass.
func TestAWrittenStoreReportsThatItExisted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mail.json")

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertContact(Contact{Address: "dEToDemoAddr", Nickname: "x"}); err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the store file must exist after a write: %v", err)
	}

	again, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !again.Existed() {
		t.Fatalf("Existed() = false for a store file present on disk; the " +
			"distinction the fix records is lost on the second open")
	}
	if again.ReadState().StoreIsEmpty() {
		t.Fatalf("a store holding one contact must not report StoreIsEmpty")
	}
	if got := again.ReadState().Contacts; got != 1 {
		t.Fatalf("ReadState().Contacts = %d, want 1", got)
	}
}

// The three populations must all be distinguishable from each other. This is the
// regression the fix exists for, stated as an inequality rather than as prose.
func TestTheThreeReadPopulationsAreDistinct(t *testing.T) {
	dir := t.TempDir()

	absent := filepath.Join(dir, "never.json")
	absentDB, err := Open(absent)
	if err != nil {
		t.Fatal(err)
	}

	emptyPath := filepath.Join(dir, "empty.json")
	emptyDB, err := Open(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	// A store that exists but holds nothing: write a contact then purge... no --
	// the honest way to reach "exists, empty" is to have written and then had
	// everything removed, but for the SHAPE of the state what matters is that the
	// file is present. Create it with an explicit empty save.
	if err := emptyDB.saveLocked(); err != nil {
		t.Fatalf("saveLocked on a fresh store: %v", err)
	}
	emptyDB, err = Open(emptyPath)
	if err != nil {
		t.Fatal(err)
	}

	fullPath := filepath.Join(dir, "full.json")
	fullDB, err := Open(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := fullDB.UpsertContact(Contact{Address: "dEToDemoAddr"}); err != nil {
		t.Fatal(err)
	}
	fullDB, err = Open(fullPath)
	if err != nil {
		t.Fatal(err)
	}

	a := absentDB.ReadState()
	e := emptyDB.ReadState()
	f := fullDB.ReadState()

	if a.StoreExisted {
		t.Fatalf("absent store reports StoreExisted: %+v", a)
	}
	if !e.StoreExisted {
		t.Fatalf("empty-but-present store reports StoreExisted false: %+v", e)
	}
	if !e.StoreIsEmpty() {
		t.Fatalf("a present store with no contacts/threads/messages must be StoreIsEmpty: %+v", e)
	}
	if f.StoreIsEmpty() {
		t.Fatalf("a store holding one contact must not be StoreIsEmpty: %+v", f)
	}

	// The three cases must not collapse into the same answer, which is the
	// original defect.
	if a.StoreExisted == e.StoreExisted {
		t.Fatalf("an absent store and a present empty store report the same "+
			"StoreExisted; that is the collapse this fix removes (absent %+v, "+
			"empty %+v)", a, e)
	}
	if e.StoreIsEmpty() == f.StoreIsEmpty() {
		t.Fatalf("an empty store and a populated store report the same "+
			"StoreIsEmpty; the QUERY-vs-STORE distinction is lost (empty %+v, "+
			"full %+v)", e, f)
	}
}

// Every count is stated, zero included. ABSENT and ZERO are different facts and
// this package keeps closing the places they became one integer.
func TestReadStateStatesZeroRatherThanOmittingIt(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "mail.json"))
	if err != nil {
		t.Fatal(err)
	}
	state := db.ReadState()
	if state.Contacts != 0 || state.Threads != 0 || state.Messages != 0 {
		t.Fatalf("a fresh store must state 0 on every axis, got %+v", state)
	}
	// The zero is stated, not inferred from an absent field: this is a struct, so
	// the assertion above IS the statement. The meaningful half is that the
	// renderer distinguishes it from the absent case, pinned in cmd/spore.
}
