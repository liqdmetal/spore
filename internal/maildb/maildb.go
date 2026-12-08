package maildb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/liqdmetal/spore/internal/bounds"
	"github.com/liqdmetal/spore/internal/ratchet"
)

// Package maildb is the local, private mail store for a Spore endpoint: the
// address book (contacts + allowlist), the thread index, and the search
// index over decrypted messages. Everything lives in one JSON file under the
// state dir with 0600 perms and is endpoint-local by construction — it is
// never uploaded, never shipped to a chain or mailbox, and never leaves the
// machine. It is a convenience index only: the ciphertext bodies and ratchet
// sessions remain the source of truth.

var (
	ErrNotFound = errors.New("maildb: not found")
	ErrDup      = errors.New("maildb: already exists")
	// ErrStoreFull is the refusal saveLocked returns when the store it would
	// have to write is larger than the cap Open enforces on the way back in.
	// It is a sentinel so a caller can distinguish "this message did not fit"
	// from "the disk is broken", which are different operator actions.
	ErrStoreFull = errors.New("maildb: store is full")
)

// Contact is one address-book entry. The chain address is the key; the
// pinned sig is the out-of-band trust anchor that must match a bundle's
// SPK_sig (TOFU/key-continuity). Blocked is the hard allowlist: messages
// from a blocked contact are not accepted.
//
// PrekeyURL and Bundle are the two ways to reach this contact's prekey
// material, both recorded from a signed invite:
//
//   - PrekeyURL is a mailbox GET /prekey endpoint. Preferred, because it hands
//     out a FRESH single-use prekey per sender.
//   - Bundle is the prekey bundle the invite itself carried, used as a fallback
//     when the URL is absent or unreachable — so a contact added from an invite
//     stays messagable even if their mailbox is down.
//
// A stored Bundle is only ever a hint: EstablishInitiator still verifies it
// against Pinned, so a substituted or corrupted stored bundle cannot be used.
type Contact struct {
	Address   string             `json:"address"`
	Nickname  string             `json:"nickname,omitempty"`
	Pinned    string             `json:"pinned_sig,omitempty"`
	PrekeyURL string             `json:"prekey_url,omitempty"`
	Bundle    *ratchet.SPKBundle `json:"bundle,omitempty"`
	Added     int64              `json:"added"`
	Blocked   bool               `json:"blocked,omitempty"`
	// FabricSeed is the shared relay-fabric handle seed (64-char hex, from
	// the contact's invite; WIRE_SPEC §8). Empty = no fabric routing.
	FabricSeed string `json:"fabric_seed,omitempty"`
	// FabricRelays is the comma-separated default relay list for this
	// contact. Empty = chain-carried whisper pointers only.
	FabricRelays string `json:"fabric_relays,omitempty"`
}

// Thread is one conversation, keyed by ratchet session id (hex). It holds
// the metadata recv-e2 needs to group and display, plus the last-activity
// time for sorting.
type Thread struct {
	SessionID string `json:"session_id"` // hex
	Peer      string `json:"peer"`       // chain address
	LastAt    int64  `json:"last_at"`
	Count     int    `json:"count"`
}

// MessageMeta is one indexed decrypted message: pointer (txid) + session +
// sender + time + subject/first line. The full body is NOT stored here by
// default (it may live in the out-dir / mailbox log); this is the search
// index entry.
type MessageMeta struct {
	TxID      string `json:"txid"`
	SessionID string `json:"session_id"`
	Peer      string `json:"peer"`
	At        int64  `json:"at"`
	Snippet   string `json:"snippet"`
}

// MailDB is a thread-safe, JSON-file-backed mail store with an optional tokenized inverted index.
// StoreCap bounds the mail store on disk, in bytes: ONE number read by BOTH
// sides of the round trip.
//
// THE REFUSAL NAMES A COMMAND THIS BINARY HAS. It used to print
// `spore mail purge -older-than <duration>`, and there is no top-level `mail`
// command at all -- cmd/spore/main.go dispatches 50 commands and `mail` is not
// one of them. The real invocation is `spore msg mail -db PATH purge -older-than
// DUR`, reached through the `msg` arm. The message now carries the store's own
// path and a duration that Go's time.ParseDuration accepts, because the old
// `<duration>` placeholder was not a value anyone could paste: `spore mail purge
// -older-than 30d` fails on `30d` too, which is a second dead end at the same
// occasion. `the_advertised_remedy_resolves_test.go` measures the printed words
// against the two files that own the dispatch, so renaming the command reddens
// it rather than quietly re-stranding the message.
//
// WHY A SINGLE CONSTANT AND NOT A LITERAL AT EACH SITE. `Open` enforced a
// 512 KiB cap through bounds.ReadBound while `saveLocked` enforced nothing at
// all, so the store could be written to a size its own loader would refuse.
// MEASURED 2026-12-05 against the shipped code at 97b2c13, driving the real
// RecordMessage in a loop on a temp store:
//
//	after 2,126 messages   file on disk 614,603 B
//	Open's read cap                        524,288 B
//	reopen                "maildb: ... bounds: exceeds read limit"
//
// The write that crossed the cap returned NO error. The failure surfaced on the
// NEXT PROCESS START, as a store that cannot be opened -- which is this repo's
// standing defect class in its most expensive form, because the two functions
// that disagreed were the two halves of the same save/load pair, and the one
// that lost was the reader. Nothing had been deleted, but every message in the
// file was now unreachable, and the only record of the mailbox was a file the
// programme refuses to read.
//
// It is also bar 4 of ROADMAP-PRODUCTION.md: retention is neither bounded nor
// explicit when the bound is invisible and the failure is silent.
const StoreCap = 512 << 10

type MailDB struct {
	mu        sync.RWMutex
	path      string
	contacts  map[string]Contact
	threads   map[string]Thread
	messages  []MessageMeta
	allowOnly bool // allowlist-only mode: only known (non-blocked) contacts can message
	idx       *InvertedIndex
}

// Open loads (or creates) the mail store at path.
func Open(path string) (*MailDB, error) {
	m := &MailDB{path: path, contacts: map[string]Contact{}, threads: map[string]Thread{}, idx: NewInvertedIndex(1024)}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	raw, err := bounds.ReadBound(path, StoreCap) // the SAME bound saveLocked refuses to cross
	if err == nil {
		var data struct {
			Contacts map[string]Contact `json:"contacts"`
			Threads  map[string]Thread  `json:"threads"`
			Messages []MessageMeta      `json:"messages"`
		}
		if err = json.Unmarshal(raw, &data); err != nil {
			return nil, fmt.Errorf("maildb: %s is corrupt: %w", path, err)
		}
		if data.Contacts != nil {
			m.contacts = data.Contacts
		}
		if data.Threads != nil {
			m.threads = data.Threads
		}
		m.messages = data.Messages
		// Rebuild the in-memory inverted index from the loaded messages: the
		// index is a derived structure and is never persisted, so without this
		// every restart silently degraded `mail search` to an empty result set
		// (the old code linear-scanned instead, which masked the gap).
		for _, mm := range m.messages {
			m.idx.Add(mm.TxID, mm.Peer, mm.At, mm.Snippet)
		}
	} else if os.IsNotExist(err) {
		// non-existent store is fine — start fresh
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return m, nil
}

func (m *MailDB) saveLocked() error {
	data := struct {
		Contacts map[string]Contact `json:"contacts"`
		Threads  map[string]Thread  `json:"threads"`
		Messages []MessageMeta      `json:"messages"`
	}{m.contacts, m.threads, m.messages}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	// REFUSE TO WRITE A STORE THIS PACKAGE CANNOT LOAD. The check is on the
	// marshalled bytes, which is exactly what Open reads back, and it happens
	// BEFORE the temp file is created, so a refusal leaves the previous store
	// byte-identical on disk. A writer that is allowed to exceed its own
	// reader's limit does not fail here; it fails at the next start, as an
	// unopenable mailbox holding every message the user ever received.
	if len(raw) > StoreCap {
		return fmt.Errorf("%w: this store would be %d bytes, over the %d-byte "+
			"limit its own loader enforces, so it was NOT written; free space "+
			"with `spore msg mail -db %s purge -older-than 720h` and retry",
			ErrStoreFull, len(raw), StoreCap, m.path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), "maildb-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func(e error) error { tmp.Close(); os.Remove(tmpName); return e }
	if err := tmp.Chmod(0600); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(raw); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Chmod(m.path, 0600)
}

// UpsertContact adds or updates a contact (key = address). It never removes
// an existing pinned sig unless the caller explicitly sets a new one, so a
// TOFU change is a visible update, not a silent overwrite. The same rule
// applies to the invite-derived prekey route: re-adding a contact by address
// alone must not silently drop the PrekeyURL/Bundle it was introduced with,
// or a later send would fail for a reason the user never caused.
func (m *MailDB) UpsertContact(c Contact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.Address == "" {
		return errors.New("maildb: empty contact address")
	}
	if c.Added == 0 {
		c.Added = time.Now().Unix()
	}
	if old, ok := m.contacts[c.Address]; ok {
		if c.Pinned == "" {
			c.Pinned = old.Pinned
		}
		if c.PrekeyURL == "" {
			c.PrekeyURL = old.PrekeyURL
		}
		if c.Bundle == nil {
			c.Bundle = old.Bundle
		}
	}
	m.contacts[c.Address] = c
	return m.saveLocked()
}

func (m *MailDB) Contact(addr string) (Contact, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.contacts[addr]
	return c, ok
}

func (m *MailDB) Contacts() []Contact {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Contact, 0, len(m.contacts))
	for _, c := range m.contacts {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// Allowed reports whether addr is NOT blocked. Unknown addresses are
// allowed (blocklist semantics) unless allowlist-only mode is on, in which
// case only known contacts are accepted.
func (m *MailDB) Allowed(addr string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.allowOnly {
		_, ok := m.contacts[addr]
		return ok
	}
	c, ok := m.contacts[addr]
	return !ok || !c.Blocked
}

// SetAllowOnly toggles allowlist-only mode (only known contacts can message
// you).
func (m *MailDB) SetAllowOnly(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowOnly = v
}

// PeerForSession returns the chain peer recorded for a ratchet session, if one
// has been attributed to it.
//
// A frame delivered by the relay fabric carries no sender of its own: its
// pointer is a route handle, a CID, a burn deadline and an optional locator, and
// the drain hands back raw pointer bytes with no chain transaction behind them.
// So the only place a fabric frame's identity can come from is the session the
// drained handle was derived from, which the chain path attributed when the init
// frame arrived (an init never rides the fabric).
//
// ok is false when the session is unknown and when its thread was created with
// no peer. Both mean "cannot attribute this frame", which callers must not read
// as "the peer is blocked": an unattributable frame is not a frame known to be
// safe, and the caller decides that differently in allowlist-only mode.
func (m *MailDB) PeerForSession(sessionIDHex string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.threads[sessionIDHex]
	if !ok || t.Peer == "" {
		return "", false
	}
	return t.Peer, true
}

// RecordMessage indexes a decrypted message into its thread and the search
// index.
func (m *MailDB) RecordMessage(sessionIDHex, peer, txid string, at time.Time, plaintext []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snippet := truncateUTF8(string(plaintext), 120)
	t := m.threads[sessionIDHex]
	prevThread, had := t, t.SessionID != ""
	if t.SessionID == "" {
		t = Thread{SessionID: sessionIDHex, Peer: peer}
	}
	t.LastAt = at.Unix()
	t.Count++
	m.threads[sessionIDHex] = t
	m.messages = append(m.messages, MessageMeta{
		TxID: txid, SessionID: sessionIDHex, Peer: peer, At: at.Unix(), Snippet: snippet,
	})
	// Index for tokenized search
	if m.idx != nil {
		m.idx.Add(txid, peer, at.Unix(), snippet)
	}
	if err := m.saveLocked(); err != nil {
		// A REFUSED SAVE MUST LEAVE THE VIEW EXACTLY AS IT FOUND IT, in memory
		// as well as on disk. The append above already mutated four things
		// (messages, the thread's Count/LastAt, and the inverted index), and
		// leaving them mutated after a refusal would make the process describe
		// a message that no store holds -- so the next Search would return a
		// txid that `mail list` on the same store could not find, and a later
		// save of an unrelated contact would quietly persist it.
		m.messages = m.messages[:len(m.messages)-1]
		if had {
			m.threads[sessionIDHex] = prevThread
		} else {
			delete(m.threads, sessionIDHex)
		}
		if m.idx != nil {
			// The index is append-only and positional, so it cannot be
			// truncated by one; rebuild it from the surviving messages.
			m.idx = NewInvertedIndex(len(m.messages) + 1)
			for _, mm := range m.messages {
				m.idx.Add(mm.TxID, mm.Peer, mm.At, mm.Snippet)
			}
		}
		return err
	}
	return nil
}

func (m *MailDB) Threads() []Thread {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Thread, 0, len(m.threads))
	for _, t := range m.threads {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastAt > out[j].LastAt })
	return out
}

// SearchQuery is a parsed search: every term in All must match (AND), plus
// optional scoping by sender, thread, or txid, and a phrase (exact
// substring, all terms). A token in AnyOf matches if any listed token does.
// Matching is case-insensitive.
type SearchQuery struct {
	All    []string // all of these tokens must appear (AND)
	AnyOf  []string // any of these tokens may appear
	Not    []string // none of these tokens may appear
	Phrase string   // exact case-insensitive substring (optional)
	Peer   string   // scope: sender/peer address (exact)
	Thread string   // scope: session id hex (exact)
	TxID   string   // scope: txid (exact)
}

// SearchResult is one hit plus the matched snippet with the matched terms
// marked up with the standard marker pair so the CLI can highlight without
// importing a rendering dependency.
type SearchResult struct {
	MessageMeta
	Matched bool // always true; kept for clarity
}

func matchesQuery(mm MessageMeta, q SearchQuery) bool {
	peer := strings.ToLower(mm.Peer)
	txid := strings.ToLower(mm.TxID)
	thread := strings.ToLower(mm.SessionID)
	text := strings.ToLower(mm.Snippet)
	for _, t := range q.All {
		if !strings.Contains(text, t) {
			return false
		}
	}
	if len(q.AnyOf) > 0 {
		any := false
		for _, t := range q.AnyOf {
			if strings.Contains(text, t) {
				any = true
				break
			}
		}
		if !any {
			return false
		}
	}
	for _, t := range q.Not {
		if strings.Contains(text, t) {
			return false
		}
	}
	if q.Phrase != "" && !strings.Contains(text, strings.ToLower(q.Phrase)) {
		return false
	}
	if q.Peer != "" && peer != strings.ToLower(q.Peer) {
		return false
	}
	if q.Thread != "" && thread != strings.ToLower(q.Thread) {
		return false
	}
	if q.TxID != "" && txid != strings.ToLower(q.TxID) {
		return false
	}
	return true
}

// Search runs a parsed query over the indexed messages, newest first.
//
// The inverted index serves as a candidate prefilter. Its contract is that it
// may only ever WIDEN the result: it exists to skip work, never to decide a
// match, and matchesQuery keeps the final say for Phrase, Not, and the
// peer/thread/txid scopes.
//
// THAT CONTRACT WAS VIOLATED for any term containing whitespace, and the
// violation was silent in the worst direction — a search that answers "no such
// message" about a message sitting in the store. The index is keyed by
// whitespace-delimited tokens (tokenize = maximal non-space runs), so a term
// like `hello world` can never be a substring of one token. Feed such a term to
// PositionsContaining and the candidate set comes back EMPTY, which the loop
// below reads as "the index proves no message matches", so the query returns
// nothing without ever consulting matchesQuery — which would have accepted the
// message, because it asks strings.Contains over the whole snippet.
//
// MEASURED 2026-12-06 on the shipped code at 8f147cc, one store, one body
// ("the meeting is postponed until friday"):
//
//	query                                   Search()  matchesQuery()
//	All=[meeting]                                  1               1
//	All=[meeting is]   (a quoted phrase)           0               1
//	All=[postponed until friday]                   0               1
//	AnyOf=[alpha, beta gamma]                      0               1
//	All=[""]           (empty term)                1               2
//
// So the fix is not a new rule, it is the prefilter honouring its own rule:
// expand every term into the tokens the index is actually keyed by, and when a
// term contains NO token at all (empty or whitespace-only) refuse to prefilter
// instead of prefiltering to nothing — such a term matches every snippet the
// exact matcher sees, so no candidate set can bound it.
//
// Why expansion is still a superset, in both directions: a message whose
// snippet contains "hello world" literally contains the tokens "hello" and
// "world", so it appears in the union; and a message containing those tokens
// apart from each other is merely a wasted candidate that matchesQuery then
// rejects. Nothing that used to be found stops being found.
func (m *MailDB) Search(q SearchQuery) []MessageMeta {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []MessageMeta{}
	tokenTerms, prefilterable := indexTerms(append(append([]string{}, q.All...), q.AnyOf...))
	var candidates map[int]struct{}
	if prefilterable && len(tokenTerms) > 0 {
		candidates = m.idx.PositionsContaining(tokenTerms)
	}
	for i, mm := range m.messages {
		if candidates != nil {
			if _, ok := candidates[i]; !ok {
				continue // index proves no token term can match this snippet
			}
		}
		if matchesQuery(mm, q) {
			out = append(out, mm)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

// indexTerms expands query terms into the whitespace-delimited tokens the
// inverted index is keyed by, and reports whether the prefilter can be used at
// all.
//
// Two cases the caller must not paper over:
//
//   - A term with a space ("hello world", or a comma-separated -any value that
//     contains one) is one term to matchesQuery and several tokens to the index.
//     Passing it whole makes the index answer "no match" for a message that is
//     right there.
//   - A term with NO token ("" or "   ") is accepted by strings.Contains
//     against every snippet, so it matches messages the index has no position
//     for at all — a whitespace-only body, for instance. ok=false is the honest
//     answer: this query cannot be bounded by the index, so scan it.
//
// Tokens are lowercased to match the index's own key space. That widens the
// candidate set for a caller who passes an uppercase term, which is the safe
// direction: the exact matcher still decides.
func indexTerms(terms []string) (out []string, ok bool) {
	for _, t := range terms {
		sub := strings.Fields(t)
		if len(sub) == 0 {
			return nil, false
		}
		for _, s := range sub {
			out = append(out, strings.ToLower(s))
		}
	}
	return out, true
}

// SearchSimple is the one-shot convenience for "all these words": it parses
// the space-separated query into All tokens (case-insensitive AND).
func (m *MailDB) SearchSimple(q string) []MessageMeta {
	tokens := strings.Fields(strings.ToLower(q))
	return m.Search(SearchQuery{All: tokens})
}

// Highlight returns the snippet with every occurrence of any of the given
// terms wrapped in the ASCII record separator pairs, so a caller can split
// on \x1e and render with inverse-video/bold without a template library.
// Returns the original snippet when no term matches.
//
// MATCHING IS CASE-INSENSITIVE, because SEARCH is. MEASURED 2026-12-06 on the
// tree before this fix: `Search` folds both sides with `strings.ToLower`
// (maildb.go:391/414) and `mail search` lowercases every bare token before
// building the query, so
//
//	mail search meeting      ->  "Meeting notes for Tuesday"
//
// was FOUND and then rendered completely unmarked. The tool said "here is your
// hit" and showed no hit. `-phrase` has the same shape from the other side:
// its help text promises "exact case-insensitive phrase", the search honours
// it, and the highlighter did not -- a query of `-phrase meeting` matched the
// stored `Meeting` and marked nothing, while `-phrase Meeting` marked it. Two
// spellings of one query produced two different pictures of the same mail.
//
// THREE MORE SHAPES, each measured the same run:
//
//  1. A repeated term marked the same span twice (`dock`, `dock` gave
//     "\x1e\x1edock\x1f\x1f"), which breaks the one documented contract of
//     this function: a caller splitting on \x1e gets an empty leading field.
//     `mail search` reaches it whenever an AND token also appears as the
//     phrase, since it appends `q.Phrase` to `q.All` unconditionally.
//  2. Overlapping terms fragmented the wider one: with `meet` and `meeting`,
//     whichever ran first won, so "Meeting" could be marked as "Meet"+ing.
//  3. Replacement was done on the RAW snippet with a term the caller may have
//     lowercased, so the marking depended on how the query was spelled rather
//     than on what the stored text says.
//
// The fix matches on the ORIGINAL bytes with a case-folded pattern and splices
// the original text back in, so a mark always reproduces the sender's own
// spelling. Byte offsets come from the regexp engine against the unmodified
// string, so a fold that changes byte length (U+0130 lowers to two runes) can
// never misalign the splice -- the reason this is not done by replacing against
// a lowercased copy.
func (m *MailDB) Highlight(snippet string, terms []string) string {
	type span struct{ lo, hi int }
	var spans []span
	// LONGEST FIRST: a wider term must claim its span before a shorter term
	// that is merely a prefix of it fragments it.
	ordered := append([]string(nil), terms...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return len(ordered[i]) > len(ordered[j])
	})
	seen := make(map[string]bool, len(ordered))
	for _, t := range ordered {
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if seen[key] {
			// A repeated term would mark its own span a second time.
			continue
		}
		seen[key] = true
		re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(t))
		if err != nil {
			// An uncompilable term is not a reason to stop marking the rest.
			continue
		}
		for _, loc := range re.FindAllStringIndex(snippet, -1) {
			spans = append(spans, span{loc[0], loc[1]})
		}
	}
	if len(spans) == 0 {
		return snippet
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].lo != spans[j].lo {
			return spans[i].lo < spans[j].lo
		}
		return spans[i].hi > spans[j].hi
	})
	var b strings.Builder
	b.Grow(len(snippet) + 2*len(spans))
	cursor := 0
	for _, sp := range spans {
		if sp.lo < cursor {
			// Overlaps a span already emitted; the wider one keeps it.
			continue
		}
		b.WriteString(snippet[cursor:sp.lo])
		b.WriteByte('\x1e')
		b.WriteString(snippet[sp.lo:sp.hi])
		b.WriteByte('\x1f')
		cursor = sp.hi
	}
	b.WriteString(snippet[cursor:])
	return b.String()
}

// Messages returns all indexed messages, newest first.
func (m *MailDB) Messages() []MessageMeta {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := append([]MessageMeta(nil), m.messages...)
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

// Purge deletes every indexed message older than `before` and drops threads
// left with zero messages. The local store keeps decrypted snippets for
// search — this is how a user bounds that retention on their own terms.
// Returns the number of messages removed.
func (m *MailDB) Purge(before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := before.Unix()
	kept := make([]MessageMeta, 0, len(m.messages))
	removed := 0
	for _, mm := range m.messages {
		if mm.At < cutoff {
			removed++
			continue
		}
		kept = append(kept, mm)
	}
	// A REFUSED SAVE MUST LEAVE THE VIEW EXACTLY AS IT FOUND IT, in memory as
	// well as on disk. This is the same rule `RecordMessage` already states for
	// its own append, and `Purge` was the one writer that did not keep it: it
	// assigned `m.messages = kept` and rewrote every thread counter BEFORE
	// `saveLocked`, so a refused save returned with the process describing an
	// emptied mailbox while the store still held every message.
	//
	// The index half is worse than the message half, because the rebuild below
	// runs only on the path that got PAST the error return. A refused purge
	// therefore left `m.idx` holding positions for messages no longer in
	// `m.messages`, and the NEXT append landed at a different position in each
	// -- so a message that exists, is in the view, and contains the token became
	// unsearchable.
	//
	// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real `Purge`, two runs
	// differing ONLY in whether the save could succeed (the failing one points
	// the store at a directory that does not exist):
	//
	//   control  purge ok      messages=1 idxN=1  search(delta)=[tx4]
	//   subject  purge refused messages=1 idxN=4  search(delta)=[]   <- DEFECT
	//
	// Same message count, same on-disk store (reopened from the real path it
	// held tx4 and `search(delta)` found it), and the live process could not.
	// The index size is the fingerprint: 4 entries for 1 message.
	prevMessages := m.messages
	prevThreads := make(map[string]Thread, len(m.threads))
	for id, t := range m.threads {
		prevThreads[id] = t
	}
	m.messages = kept
	if removed > 0 {
		// Rebuild thread counters from the surviving messages so counts and
		// LastAt never lie about pruned history.
		for id := range m.threads {
			t := m.threads[id]
			t.Count = 0
			t.LastAt = 0
			m.threads[id] = t
		}
		for _, mm := range kept {
			t := m.threads[mm.SessionID]
			t.Count++
			if mm.At > t.LastAt {
				t.LastAt = mm.At
			}
			m.threads[mm.SessionID] = t
		}
		for id, t := range m.threads {
			if t.Count == 0 {
				delete(m.threads, id)
			}
		}
		if err := m.saveLocked(); err != nil {
			// Undo the mutation, so a caller that ignores the error and keeps
			// using this handle sees the mailbox it actually has. The index is
			// untouched here on purpose: it was built from `prevMessages`, which
			// is what the view goes back to, so restoring the view realigns it.
			m.messages = prevMessages
			m.threads = prevThreads
			return 0, err
		}
	}
	if removed > 0 {
		// Rebuild the inverted index from the surviving messages. The index
		// is append-only (positional msgAt/snip arrays), so a compaction
		// without a rebuild would leave every entry misaligned with
		// m.messages and silently corrupt later searches.
		m.idx = NewInvertedIndex(len(m.messages))
		for _, mm := range m.messages {
			m.idx.Add(mm.TxID, mm.Peer, mm.At, mm.Snippet)
		}
	}
	return removed, nil
}

// truncateUTF8 cuts s to at most n BYTES without splitting a rune.
//
// Both snippet caps in this package used `s[:n]`, which is a byte slice. MEASURED
// 2026-11-29: a message of 119 ASCII bytes followed by one 2-byte rune became
// invalid UTF-8 at the cap and was persisted as U+FFFD — the stored snippet is
// the only copy of that text on the local side, so a cut rune is silent
// corruption of the user's own mail, and a 4-byte rune loses up to 3 bytes the
// same way. json.Marshal then writes the replacement character, so the damage
// survives round-trips and reads back as if the sender had written it.
//
// The cap is still a BYTE budget (it exists to bound the store), so this backs
// off to the last rune boundary at or below n rather than growing past it.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	// Walk back over UTF-8 continuation bytes (0b10xxxxxx) so the cut lands
	// between runes. At most 3 steps: UTF-8 runes are at most 4 bytes.
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
