package mailbox

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/liqdmetal/spore/internal/whisper"
)

// THE SURFACE A PROGRAM READS NOW STATES REFUSALS THE CLI ALREADY DID.
//
// THE DEFECT, MEASURED 2026-12-23 on DESKTOP-V52NF2O by driving the real
// handler over mailbox dirs that differed only in refusals.json:
//
//      refusals.json absent                 -> /list 200, no refusal header, counts {}
//      {"sender_not_pinned":3}             -> /list 200, no refusal header, counts {"sender_not_pinned":3}
//      null (truncated / hand-edited)       -> /list 200, no refusal header, counts {}, recordErr non-nil
//      {not json                            -> /list 200, no refusal header, counts {}, recordErr non-nil
//
// Row 2 is the defect and row 3 is its worse half. `spore mailbox list` has
// stated this for a while (reportRefusals, cmd/spore/mailboxcmd.go:1564) and
// says plainly that an unreadable record is UNKNOWN rather than zero. The
// surface a hosted client, a dashboard or another agent reads said nothing at
// all, so a client polling /list was handed a well-formed 200 with an EMPTY body
// in all four cases. Three payloads had been dropped by pin enforcement and the
// reader was told the inbox was simply empty -- "a tool reporting 0 total is not
// empty data", which is this repo's standing defect class.
//
// A HEADER, NOT A BODY CHANGE, for the reason the skip and undated headers next
// door are: the body is a bare JSON array of Message and every client in the
// wild decodes it into []Message. Wrapping it to carry counts would break every
// one of them to report a fact about what never reached the array.
//
// ABSENT IS NOT ZERO, AND UNKNOWN IS NOT ZERO EITHER -- three states, stated
// apart:
//
//      no header                     nothing was refused, and the record was read
//      X-Spore-Refusals: 3           three payloads were refused (known causes only)
//      X-Spore-Refusals-Unknown: ... the durable record could not be READ, so the
//                                    count is unknown and no count is stated
//
// The third state is not decoration. row 3 above is a mailbox that has refused
// an unknown number of payloads, and reporting 0 for it would be the same
// confident-wrong answer `mailbox list` was taught to avoid.
//
// UNKNOWN CAUSES ARE NAMED, NEVER SUMMED INTO THE TOTAL. This mirrors
// reportRefusals' own rule: a count written by another build is real, so it is
// rendered, but "3 payloads were dropped" and "3 counts under a cause this build
// cannot name" have opposite remedies, so it is kept out of the count and stated
// separately.
//
// WHY THE COUNTS ARE SAFE TO PUBLISH. The stored record holds counts only -- no
// key, no message material, no sender identity (refusals_persist.go, its own
// header). /list is token-gated, so the only reader is the recipient's own
// client, and the cause strings are already public vocabulary from
// internal/whisper.

const (
	// refusalsHeader carries the count of payloads dropped under a cause this
	// build defines. Set ONLY when that count is nonzero.
	refusalsHeader = "X-Spore-Refusals"
	// refusalsBreakdownHeader names each known cause with its count, so the
	// number in refusalsHeader can be acted on rather than only noted.
	refusalsBreakdownHeader = "X-Spore-Refusals-Breakdown"
	// refusalsUnknownHeader is set when the durable record exists but could not
	// be read. When present, refusalsHeader is deliberately ABSENT: the count is
	// unknown, and stating one would be the collapse this file removes.
	refusalsUnknownHeader = "X-Spore-Refusals-Unknown"
	// refusalsUnattributedHeader carries the sum of counts whose cause this
	// build cannot name, kept OUT of refusalsHeader for the reason above.
	refusalsUnattributedHeader = "X-Spore-Refusals-Unattributed"
	// refusalsBasisHeader states WHAT PERIOD the count covers, because it is the
	// only header on this response whose number is not recomputed per read.
	// Without it "3 refused" reads as a fact about this poll and is really a
	// standing total the client may have already acted on.
	refusalsBasisHeader = "X-Spore-Refusals-Basis"
	// refusalsBasisLifetime is the only value this build writes: the durable
	// record accumulates for the life of the mailbox directory.
	refusalsBasisLifetime = "durable-lifetime"
	// refusalsUnreadable is the fixed value of refusalsUnknownHeader. It names
	// the STATE and never the cause's text, which can carry a filesystem path.
	refusalsUnreadable = "unreadable"
)

// knownRefusalCause is the vocabulary as CONSTANTS, and the indirection is a
// compile constraint rather than taste.
//
// `whisper.IsKnownRefusalCause` would be the obvious call, and it is what the
// first draft used. It cannot be used HERE: an existing overlay control in
// cmd/spore (TestControlThePreFixSurfaceSumsAnUnknownCause) compiles this
// package against whisper/refusal.go pinned to blob ca00ce21, and that blob
// carries the type and all eight constants but NEITHER KnownRefusalCauses NOR
// IsKnownRefusalCause. Measured 2026-12-23, the first draft failed as
// `internal\mailbox\refusal_surface.go:94: undefined: whisper.IsKnownRefusalCause`
// -- the control reported "the overlay tree did not COMPILE, so the control
// measured nothing", which is a build error masquerading as a verdict.
//
// The CONSTANTS survive every overlay in the tree, so the list is spelled here
// and a test pins it against whisper.KnownRefusalCauses() so the two cannot
// drift: a cause added upstream reddens that pin rather than silently landing in
// the unattributable header.
var knownRefusalCause = []whisper.RefusalCause{
	whisper.RefusalNotEnvelope,
	whisper.RefusalNoKey,
	whisper.RefusalUndecryptable,
	whisper.RefusalUnsigned,
	whisper.RefusalUnpinned,
	whisper.RefusalInner,
	whisper.RefusalUnreported,
}

// isKnownRefusalCause reports whether c is in the list above. RefusalNone is not
// a cause and is not a member, matching whisper's own contract.
func isKnownRefusalCause(c whisper.RefusalCause) bool {
	for _, known := range knownRefusalCause {
		if known == c {
			return true
		}
	}
	return false
}

// refusalSurface is the split of RefusalCounts() into the three populations the
// three headers describe: causes this build can name, their total, and the
// counts written under causes it cannot.
type refusalSurface struct {
	known        []string // sorted "cause=count" fragments
	knownTotal   int
	unattributed int
	hasUnknown   bool
}

// refusalSurfaceOf splits the durable counts the way reportRefusals does, so the
// two surfaces cannot disagree about what the numbers mean.
func refusalSurfaceOf(counts map[whisper.RefusalCause]int) refusalSurface {
	var s refusalSurface
	for cause, n := range counts {
		if isKnownRefusalCause(cause) {
			s.knownTotal += n
			s.known = append(s.known, string(cause)+"="+strconv.Itoa(n))
			continue
		}
		s.unattributed += n
		s.hasUnknown = true
	}
	sort.Strings(s.known)
	return s
}

// stateRefusals writes the refusal headers for this Mailbox, or none at all when
// nothing was refused and the record was readable.
//
// THE TIME BASE IS NOT THE ONE THE NEIGHBOURING HEADERS USE, and saying so is the
// point of refusalsBasisHeader. The skip and undated counts beside this one are
// recomputed on every read, so they really do describe this response. These are
// not: RefusalCounts() reads a DURABLE record that survives restarts and is
// incremented only when a payload is dropped, so the same figure is republished
// on every response until another refusal happens.
//
// MEASURED 2026-12-13 on DESKTOP-V52NF2O by driving the real handler twice over
// ONE unchanged mailbox dir holding {"sender_not_pinned":3}:
//
//      read 0  ->  X-Spore-Refusals: 3
//      read 1  ->  X-Spore-Refusals: 3        (nothing was refused between)
//
// and across a restart in the same dir, 1 refusal then a reopen then 1 more:
// map[sender_not_pinned:1] -> reopened reads 1 -> map[sender_not_pinned:2].
// So the count is lifetime-of-the-record, and a client that polls cannot tell
// "3 dropped since I last asked" from "3 dropped ever" without this header.
func stateRefusals(w http.ResponseWriter, m *Mailbox) {
	// THE UNREADABLE-RECORD BRANCH COMES FIRST. An error here means the counts
	// map is empty BECAUSE the record could not be read, not because nothing was
	// refused, and RefusalCounts() cannot tell the caller which.
	//
	// A FIXED TOKEN, NEVER err.Error(). `loadRefusals` returns `os.ReadFile`'s
	// error unwrapped, and an *os.PathError renders as `open C:\...\refusals.json:
	// permission denied` -- the mailbox's ABSOLUTE PATH, into a response header,
	// visible to any client holding the token. The state is what this surface
	// owes a program; the detail belongs to `mailbox list`, which prints it to
	// the operator's own terminal. Measured 2026-12-23: the raw form does carry
	// the directory.
	if err := m.RefusalRecordError(); err != nil {
		w.Header().Set(refusalsUnknownHeader, refusalsUnreadable)
		return
	}
	s := refusalSurfaceOf(m.RefusalCounts())
	if s.knownTotal > 0 {
		w.Header().Set(refusalsHeader, strconv.Itoa(s.knownTotal))
		w.Header().Set(refusalsBreakdownHeader, strings.Join(s.known, ";"))
		w.Header().Set(refusalsBasisHeader, refusalsBasisLifetime)
	}
	if s.unattributed > 0 {
		w.Header().Set(refusalsUnattributedHeader, strconv.Itoa(s.unattributed))
		// THE BASIS APPLIES TO THIS COUNT TOO. An unattributed total is read off
		// the SAME durable record, so a client that got here with only the
		// unattributed header set would otherwise have no period for it.
		w.Header().Set(refusalsBasisHeader, refusalsBasisLifetime)
	}
}
