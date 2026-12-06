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
// The two populations have opposite remedies. "No store at this path" is a wrong
// -db path or a step that never ran; the next action is to point -db somewhere
// real. "The store exists and holds nothing" is a real answer about a real
// store; the next action is to wait for mail. `Open` cannot tell them apart on
// its own, because a missing file is not an error there -- it means "start
// fresh" -- so the fact has to be recovered before it is reported.
//
// WHY THIS IS ITS OWN FILE, and that is not cosmetic. `internal/maildb` carries
// by-value controls that OVERLAY maildb.go with a pinned pre-fix blob and then
// build the package (highlight_matches_what_search_found_test.go and
// search_term_shape_test.go). Adding a symbol to maildb.go makes that symbol one
// the overlaid package must still compile, so the first draft of this fix broke
// TWO PRE-EXISTING controls with `db.Existed undefined` -- and a control that
// dies of a build error has measured nothing. Deriving the state here keeps those
// controls compiling against the old blob, and it is why every helper below
// touches only fields the pre-fix struct already has (path, contacts, threads,
// messages).
//
// The state is DERIVED AT CALL TIME rather than recorded at Open, and that is the
// better answer rather than a shortcut: Open on a missing path leaves the file
// missing (it does not create it), so a fresh store reads as absent either way;
// and a store deleted between open and report reads as absent, which is true of
// the store at the moment the sentence is printed.

import "os"

// Existed reports whether a store file is present at this store's path.
func (m *MailDB) Existed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.storeFilePresentLocked()
}

// storeFilePresentLocked is the shared read; the caller holds the lock.
func (m *MailDB) storeFilePresentLocked() bool {
	if m.path == "" {
		return false
	}
	_, err := os.Stat(m.path)
	return err == nil
}

// ReadState is what an empty read of this store should say about itself.
//
// Every count is always stated, zero included, because ABSENT and ZERO are
// different facts and this package keeps closing the places they collapsed into
// one integer.
type ReadState struct {
	StoreExisted bool
	Contacts     int
	Threads      int
	Messages     int
}

// StoreIsEmpty reports whether the store holds nothing at all, which is the only
// case where "nothing to show" is an answer about the STORE rather than about
// the QUERY.
func (s ReadState) StoreIsEmpty() bool {
	return s.Contacts == 0 && s.Threads == 0 && s.Messages == 0
}

// ReadState derives the shape an empty read reports.
func (m *MailDB) ReadState() ReadState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return ReadState{
		StoreExisted: m.storeFilePresentLocked(),
		Contacts:     len(m.contacts),
		Threads:      len(m.threads),
		Messages:     len(m.messages),
	}
}
