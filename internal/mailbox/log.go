package mailbox

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// ErrCorrupt is returned when the message log is unusable (missing key, etc.).
var ErrCorrupt = errors.New("mailbox: corrupt message log")

// ErrNoDeliveryKey is returned by Add for a message that carries neither a
// TxID nor a CID. Such a record has no identity to deduplicate on, so storing
// it would either collide with every other keyless record or need an invented
// key; refusing it names the caller's bug instead.
var ErrNoDeliveryKey = errors.New("mailbox: message carries no delivery key (txid or cid)")

// DefaultLogTTL is how long a decrypted message stays in the on-disk log
// before Trim rewrites it away. The audit (H5) called out the old plaintext,
// forever log as contradicting the "messages rot" privacy model; this bound
// plus encryption closes that.
const DefaultLogTTL = 30 * 24 * time.Hour

// maxClockSkew is how far AHEAD of the trim clock a ReceivedAt may sit and
// still be believed. NTP correction and a suspended VM both move a clock by
// seconds to minutes; a stamp hours or years in the future is not a young
// message, it is a clock that moved, and Trim re-stamps it (see Future).
const maxClockSkew = 5 * time.Minute

// MaxClockSkew is maxClockSkew, exported, so a DISPLAY surface can state the
// same bound the retention path enforces instead of restating the number and
// drifting from it.
const MaxClockSkew = maxClockSkew

// FutureStamped reports whether receivedAt sits further ahead of now than any
// real clock skew explains, which is the SAME test Trim applies before it
// re-stamps a record (see Future), not a second spelling of it.
//
// It exists because that bound was enforced by retention and stated by nothing
// else. MEASURED 2026-12-16 at 46fc7ac: with a record stamped a century ahead,
// `receivedStamp` rendered "2126-11-10 03:04" -- an ordinary inbox date -- and
// neither `mailbox list` nor `mailbox get` printed a word about it, so the one
// record whose age can never expire read exactly like a normal one. Trim
// repairing the stamp is not the same as the recipient being told it happened.
func FutureStamped(receivedAt int64, now time.Time) bool {
	return receivedAt > now.Add(maxClockSkew).Unix()
}

// MessageLog is the durable store of decrypted messages. Every line is
// ENCRYPTED (XChaCha20-Poly1305, key derived from the mailbox's X25519 scalar
// via HKDF, fresh random nonce per line) and base64-encoded — the on-disk log
// no longer defeats the compost model (audit H5). Legacy PLAINTEXT JSON lines
// from older versions are still read (migration) and are re-encrypted whenever
// the log is rewritten by Trim.
//
// A delivery-key INDEX (txid, else cid) is held in memory and maintained on
// Add, so Has is O(1) instead of rescanning the whole file on every delivery
// (the old O(n²) behavior).
//
// Corruption tolerance: a malformed or undecryptable line is SKIPPED (counted
// via CorruptLines) instead of failing the whole log — a crash mid-write can
// no longer brick the mailbox.
//
// It is safe for concurrent use within one process.
type MessageLog struct {
	mu   sync.Mutex
	path string
	aead cipherAEAD
	// index of delivery keys (txid, else cid) -> present.
	index map[string]bool
	// corrupt counts undecryptable lines seen on the last full read.
	corrupt int
	// unreadableLines and unparsedLines SPLIT `corrupt`, because one number
	// cannot answer the question it is read for.
	//
	// `corrupt` is what every surface publishes (`CorruptLines`, `mailbox
	// list`), and it sums three populations whose REMEDIES are opposite:
	//
	//   (a) neither base64 nor JSON            -> nothing can ever recover it,
	//                                             Trim DESTROYS it
	//   (b) sealed-shaped, will not open       -> the KEY is wrong or rotated;
	//                                             recoverable with the right
	//                                             key, Trim PRESERVES it
	//   (c) the key OPENED it, not a Message   -> the READER is wrong; the
	//                                             plaintext is available right
	//                                             now, Trim PRESERVES it
	//
	// MEASURED 2026-12-10 on one log holding all three plus one live message,
	// reopened under the right key: `All()` returned 1 message and
	// `CorruptLines()` returned 3, so the daemon and `mailbox list` said the
	// same thing about a destroyed line, a line a rotated key can still open,
	// and a line whose bytes are recoverable at that instant. TrimReport had
	// ALREADY learned to separate them (dropped 1 / unreadable 1 / unparsed
	// 1) -- the read path, which is the surface an operator actually consults,
	// had not. That is the same one-status-several-causes class this package
	// keeps closing, one layer down from where the last version closed it.
	//
	// Both are counted on EVERY full read, so they cannot go stale behind a
	// Trim the way `corrupt` could.
	unreadableLines int
	unparsedLines   int
	// destroyedLines counts the (a) class: lines this read saw and that NOTHING
	// can ever recover, because they are neither a sealed record nor a legacy
	// plaintext one. Trim is the only thing that removes them, so this is the
	// only corrupt population for which "lost" is the right word.
	destroyedLines int
	// undated counts messages Trim dropped because their age could not be
	// proven (a legacy line written before received_at existed). Reported so
	// the loss is visible instead of silent.
	undated int
	// rotted counts messages Trim dropped because their age exceeded the TTL.
	// It is counted so a trim that ages out the whole log cannot report the
	// same "kept 0" as a trim with nothing to do.
	rotted int
	// future counts records Trim re-stamped because their stamp was ahead of
	// the trim clock (see TrimReport.Future).
	future int
	// legacy counts lines the last full read accepted as PRE-ENCRYPTION
	// plaintext JSON. Trim re-encrypts them, which changes what a user can
	// recover from the file -- a text editor can read a plaintext line, and
	// after the rewrite only the key can. Until this field existed that pass
	// reported nothing at all. See TrimReport.Reencrypted.
	//
	// IT COUNTS LINES READ, NOT LINES SEALED, and conflating the two
	// was itself a defect: Trim set `reencrypted := l.legacy` BEFORE the
	// drop loop, so a legacy plaintext line that a TTL then destroyed was
	// reported as one that had been "sealed ... intact and readable with
	// the key". MEASURED 2026-12-07 over a 2-line plaintext log (one
	// record stamped 1000, one stamped now) under a 30-day TTL:
	//
	//	kept 1, rotted 1, ... (reencrypted: 2 legacy plaintext line(s) were
	//	sealed -- they are intact and readable with the key ...)
	//
	// Only ONE line survived to be sealed; the other was destroyed by the
	// same pass. A repair count that includes a destruction is the trim
	// report's own ABSENT-vs-ZERO failure pointed the other way, and it is
	// worse than a missing count because the daemon logs it as good news.
	legacy int
	// legacyKeys names the legacy plaintext records read on the last full
	// pass, so Trim can count how many of them it actually SEALED instead
	// of assuming every line it read survived. Keyed by the delivery key
	// (txid, else cid) because that is the identity Trim keeps in `index`.
	legacyKeys map[string]bool
	// reclaimUnreadable makes Trim DROP sealed-shaped lines that will not open
	// under the key in force, instead of preserving them for ever. It is OFF by
	// default on purpose: a wrong or rotated log key looks exactly like damage,
	// and rewriting the file under a rotated key destroyed the only copy of the
	// mailbox. But OFF is not the same as NO CONTROL -- P0-5 says anything this
	// messenger persists about messages either has a retention policy the USER
	// controls or the "compostable" claim is false, and a log that keeps every
	// unreadable line for ever is not compostable.
	//
	// MEASURED before this field existed: 3 sealed-shaped corrupt lines survived
	// 4 trim passes spanning 3 simulated years, and messages.log held at 279
	// bytes throughout. Nothing could reclaim them and no surface offered a way
	// to try.
	//
	// Reachability stated, not implied: nothing turns this on by default, so no
	// existing log loses a byte because of it.
	reclaimUnreadable bool
}

// SetReclaimUnreadable controls whether Trim destroys unreadable lines or
// preserves them. A caller must tell the user which it chose, because this is
// the difference between keeping mail that a rotated key can still open and
// deleting it for ever.
func (l *MessageLog) SetReclaimUnreadable(v bool) { l.reclaimUnreadable = v }

// ReclaimsUnreadable reports the policy in force, so a report can state which
// one produced it rather than leaving the reader to guess.
func (l *MessageLog) ReclaimsUnreadable() bool { return l.reclaimUnreadable }

// cipherAEAD is the subset of cipher.AEAD used here (interface for tests).
type cipherAEAD interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	NonceSize() int
}

// LogKey derives the log encryption key from the mailbox's 32-byte X25519
// scalar. A distinct HKDF info keeps the log key separate from the message
// AEAD keys derived from the same secret.
func LogKey(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, errors.New("mailbox: log key needs a 32-byte scalar")
	}
	h := hkdf.New(sha256.New, priv, nil, []byte("spore/mailbox/log/v1"))
	out := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(h, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeliverySalt derives the per-mailbox salt used to turn a chain txid into an
// opaque delivery key. A DISTINCT HKDF info keeps it separate from the log key
// and from every message AEAD key derived from the same scalar.
func DeliverySalt(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, errors.New("mailbox: delivery salt needs a 32-byte scalar")
	}
	h := hkdf.New(sha256.New, priv, nil, []byte("spore/mailbox/delivery-salt/v1"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(h, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeliveryKey returns hex(HMAC-SHA256(salt, txid)): a stable, OPAQUE surrogate
// for one delivery.
//
// WHY IT EXISTS. Under noSenderLog the mailbox promises a hosted operator
// "cannot tell WHO sent each message", and sanitize() blanks Sender and
// SenderSigPub. It did NOT blank TxID, and on EVM and Solana a txid resolves to
// its sender on any public explorer (tx.From / fee payer). The operator HAS the
// mailbox key -- `mailbox host` opens each user dir with mailbox.Open(dir, nil),
// which loads <dir>/key from the operator's own disk -- so the operator can
// decrypt the log and read every retained field. Blanking the label while
// keeping the pointer is therefore not the promise; it is the promise's shape.
//
// The txid cannot simply be dropped: it is the delivery key (keyOf), so removing
// it makes redelivery append duplicates. A deterministic surrogate keeps
// de-duplication and lookup-by-txid (Get) working while the stored record holds
// nothing that resolves to an identity.
func DeliveryKey(salt []byte, txid string) string {
	if len(salt) == 0 || txid == "" {
		return ""
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(txid))
	return hex.EncodeToString(mac.Sum(nil))
}

// OpenLog opens (creating if needed) the encrypted message log at path.
// logKey must be 32 bytes (see LogKey).
func OpenLog(path string, logKey []byte) (*MessageLog, error) {
	if path == "" {
		return nil, errors.New("mailbox: empty log path")
	}
	if len(logKey) != 32 {
		return nil, errors.New("mailbox: log key must be 32 bytes")
	}
	aead, err := chacha20poly1305.NewX(logKey)
	if err != nil {
		return nil, err
	}
	l := &MessageLog{path: path, aead: aead, index: map[string]bool{}}
	// Warm the index once; this also surfaces legacy/corrupt lines.
	if _, err := l.readAll(); err != nil {
		return nil, err
	}
	return l, nil
}

// Add appends a message (encrypted) unless one with the same delivery key
// already exists. O(1) via the index.
//
// A MESSAGE WITH NO DELIVERY KEY IS REFUSED, NOT SILENTLY DEDUPED. `keyOf`
// answers "" for a record carrying neither a TxID nor a CID, and an empty key
// is a perfectly good map key -- so the first such record indexed "" and every
// later one matched it and was DROPPED with a nil error. MEASURED 2026-12-19 at
// f746703c, driving the real MessageLog: two Adds of keyless messages both
// returned nil and All() returned ONE; and a keyless LEGACY PLAINTEXT line left
// on disk made every later keyless Add vanish while a keyed Add went through
// normally, so the loss was invisible from the caller and visible only as a
// mailbox quietly holding less than was delivered.
//
// This is the ABSENT-vs-ZERO class on the identity axis: "no delivery key" was
// read as "the same delivery key as the last one". A record that cannot be
// addressed cannot be deduplicated either, so the honest answer is an error the
// caller must handle rather than a success it cannot distinguish from a
// duplicate.
func (l *MessageLog) Add(m Message) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := keyOf(m)
	if key == "" {
		return ErrNoDeliveryKey
	}
	if l.index[key] {
		return nil
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	line, err := l.sealLine(plain)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	l.index[key] = true
	return nil
}

// Has reports whether a message with the given delivery key already exists.
// O(1) via the in-memory index.
func (l *MessageLog) Has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.index[key]
}

// All returns every stored message in append order. Corrupt lines are skipped.
func (l *MessageLog) All() ([]Message, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readAll()
}

// Count returns the number of stored messages.
func (l *MessageLog) Count() (int, error) {
	all, err := l.All()
	if err != nil {
		return 0, err
	}
	return len(all), nil
}

// UndatedDropped reports how many messages the last Trim dropped because their
// age could not be proven. Non-zero means the log held records predating
// received_at, and a retention policy could not be applied to them. A health
// signal for the daemon log: silence here must mean "nothing undated", never
// "we did not look".
func (l *MessageLog) UndatedDropped() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.undated
}

// CorruptLines reports how many undecryptable lines were skipped on the last
// full read (a health signal for the daemon log).
//
// THIS NUMBER CANNOT BE ACTED ON BY ITSELF. It sums three populations whose
// remedies are opposite -- see CorruptBreakdown, which is what a surface that
// intends to tell the operator what to DO should read.
func (l *MessageLog) CorruptLines() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.corrupt
}

// CorruptBreakdown splits CorruptLines into the three populations it sums.
//
// Callers get three named classes plus the total, and each class has exactly
// one remedy:
//
//	destroyed   nothing can recover these; Trim removes them. A LOSS.
//	unreadable  sealed-shaped and the key in force will not open them. The
//	            remedy is the RIGHT KEY (wrong or rotated), and Trim preserves
//	            the bytes so that key still works later.
//	unparsed    the key in force DECRYPTED them and the plaintext is not a
//	            Message. The remedy is the READER (a schema this build does not
//	            know); the plaintext is available right now, so this is a
//	            preservation and never a loss.
//
// The invariant `destroyed+unreadable+unparsed == total` is asserted by the
// pin file, because a split that does not add up is worse than no split.
func (l *MessageLog) CorruptBreakdown() (destroyed, unreadable, unparsed, total int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.destroyedLines, l.unreadableLines, l.unparsedLines, l.corrupt
}

// TrimReport is what ONE trim pass did, stated as what it destroyed and not
// only as what survived.
//
// The defect this exists to remove: Trim returned the kept COUNT and the two
// loss counters were left to be discovered afterwards through separate
// accessors. One of them, UndatedDropped, documented itself as "a health signal
// for the daemon log: silence here must mean 'nothing undated', never 'we did
// not look'" -- and had zero production callers, so the daemon was silent
// whether or not anything had been dropped. The other, rotted, was counted
// nowhere at all: a trim that aged out every message in the log returned 0 and
// the operator saw the same nothing as a trim that had no work to do.
//
// A count nobody displays is the same defect as a guard nobody calls. So the
// loss travels WITH the result, every field is always stated (zero included,
// because ABSENT and ZERO are different facts), and there is exactly one
// rendering of it (String) so two call sites cannot describe one event two
// ways.
// preservedLines is the two classes of unreadable line readAllSplit found,
// kept apart because Trim's correct response to each is OPPOSITE.
//
//	unreadable -- SHAPED like a sealed record, and this key will not open it.
//	              Cannot tell a rotated key from damage, so it is preserved
//	              verbatim (or reclaimed if the operator armed that).
//	unparsed   -- this key DID open it, and the plaintext is not a Message.
//	              The bytes are provably good and the plaintext is available
//	              NOW; only our reading of the record failed. Preserved
//	              verbatim, ALWAYS, and never reclaimed: the reclaim flag is
//	              documented against lines the key would not open, and these
//	              opened. Nothing else on the box can recover them either.
//
// Folding the two into one slice is what destroyed the recoverable class while
// retaining the unrecoverable one.
type preservedLines struct {
	unreadable [][]byte
	unparsed   [][]byte
}

type TrimReport struct {
	Kept    int // messages still in the log
	Rotted  int // dropped because their age exceeded the TTL
	Undated int // dropped because their age could not be proven at all
	// Future counts records whose stamp was AHEAD of the trim clock by more
	// than maxClockSkew. Their age could not be proven either -- the age test
	// can never fire on a future stamp, so they were retained for ever -- but
	// they are REPAIRED rather than dropped: re-stamped to the trim time so
	// retention applies from there. Counted so a silently rewritten timestamp
	// cannot pass as a clean pass.
	Future  int
	Corrupt int // skipped because they were neither decryptable nor valid JSON
	// Dropped counts the corrupt lines this pass actually DESTROYED: those that
	// were neither a legacy plaintext line nor SHAPED like a sealed record, so
	// nothing could ever recover them. It exists because Corrupt cannot answer
	// the destructive question. Corrupt is a HEALTH signal -- how many lines
	// would not read -- and it counts two outcomes with opposite remedies: a
	// preserved sealed-shaped line (find the key) and a destroyed garbage line
	// (accept the loss). MEASURED 2026-12-10 at ed761f4 on a log holding 1 live
	// message and 3 sealed-shaped unreadable lines: the pass preserved every
	// byte (4 lines in, 4 lines out) and still reported
	//
	//	kept 1, corrupt 3, unreadable 3, ... Lost()=true
	//
	// so the one counter that drives the daemon alert said data was destroyed on
	// a pass that destroyed none -- and the same 3 lines were rendered as both
	// PRESERVED and DESTROYED in one sentence. Corrupt keeps its meaning (every
	// consumer that asks "can I read this log" still reads the right number);
	// Lost() now asks THIS field instead.
	Dropped int
	// Unreadable counts, among those corrupt lines, the ones that are SHAPED
	// like a sealed record -- standard base64 decoding to at least a nonce
	// plus an AEAD tag -- and still would not open under the key in force.
	// Trim PRESERVES those verbatim instead of dropping them, because that
	// shape cannot distinguish a wrong or rotated log key (where every line
	// fails at once and the bytes are still good) from a genuinely damaged
	// record (where nothing can be recovered either way).
	Unreadable int
	// Reclaimed counts unreadable lines this pass DESTROYED because the operator
	// asked for it (SetReclaimUnreadable). It is a LOSS and therefore sits on the
	// Lost side: the same bytes Unreadable reports as preserved are gone, so a
	// pass that reclaims must never render like a pass that preserved. Counted
	// apart because "0 unreadable" means "there were none" while "3 reclaimed"
	// means "there were 3 and you asked for them to go".
	Reclaimed int
	// Reencrypted counts lines that were LEGACY PLAINTEXT and are now sealed.
	// It is a REWRITE, not a loss, so it sits on the Repaired side -- but it is
	// counted apart from Future because the two rewrites are different events:
	// a Future record kept its plaintext and had a stamp corrected, while a
	// Reencrypted record had its PLAINTEXT REMOVED from the file. MEASURED
	// 2026-12-06 before this field existed, driving the real Trim over a 3-line
	// plaintext log with rot disabled (ttl 0, the user's explicit opt-out):
	// messages.log went 255 -> 507 bytes, a grep for the plaintext matched
	// before and not after, and the report read
	//   "kept 3, rotted 0, undated 0, corrupt 0, unreadable 0"
	// with Lost()=false and Repaired()=false -- BYTE-IDENTICAL to a pass over
	// an already-sealed log that had no work to do. So the one event that
	// removes recoverable plaintext from the disk was the one event no daemon
	// logged, which is the exact shape TrimReport.Future was added to remove
	// one version earlier.
	Reencrypted int
	// Unparsed counts lines this key DECRYPTED whose plaintext was not a
	// Message. They are PRESERVED verbatim and are NOT a loss, which is why
	// they are counted here rather than folded into Dropped.
	//
	// MEASURED 2026-12-22 before this field existed, over a log holding one
	// live message and one line sealed with the SAME key whose plaintext was
	// `not-json-but-the-key-opened-it`:
	//
	//     before      246 B
	//     TrimReport  kept 1, corrupt 1, dropped 1, unreadable 0
	//     rendering   "...nothing could ever have recovered them"
	//     after       149 B   <- recoverable bytes destroyed
	//
	// while a line sealed under a DIFFERENT key in the same position reported
	// dropped 0, unreadable 1, preserved true and kept every byte for ever.
	// The pass destroyed the recoverable class and retained the unrecoverable
	// one, inverting both halves of P0-5 in a single run.
	Unparsed int
	// NoLog reports that THERE WAS NO LOG FILE when the pass ran, so the pass
	// examined nothing and left nothing behind.
	//
	// MEASURED 2026-12-23 on DESKTOP-V52NF2O, driving the real Mailbox over a
	// fresh directory: `Mailbox.Open` does NOT create messages.log, and the
	// first trim then REWROTE the nothing that was there, via temp-file and
	// rename, into a 0-byte messages.log.
	//
	//     after Open    messages.log absent
	//     TrimLog       err=<nil>  kept 0, rotted 0, undated 0, corrupt 0,
	//                             dropped 0, unreadable 0, reclaimed 0,
	//                             future 0, reencrypted 0, unparsed 0
	//     after Trim    messages.log EXISTS (0 bytes)
	//
	// The report had no word for it, and every verdict predicate -- Lost(),
	// Repaired(), Preserved() -- is false on all ten zero counts, so
	// trimAlertLine returned "" and BOTH daemons logged nothing. An operator's
	// directory went from "this mailbox holds no log" to "this mailbox holds
	// an empty log" with no event recorded anywhere.
	//
	// That is the absent-vs-zero shape this package keeps closing, one surface
	// over: the REPORT said a pass happened, and the FILESYSTEM said the
	// mailbox had been written to. Neither was false on its own; the pair was.
	//
	// A field rather than a silence: skipping the rewrite and saying nothing
	// would have been a second silent behaviour change, which is the defect
	// class this fix exists to remove. NoLog is true only when the file was
	// absent, so a pass over an EXISTING empty log still reports NoLog false
	// and keeps its ten zeros -- the two states stop rendering alike.
	NoLog bool
	// AgeRotOff reports that AGE-BASED ROT WAS NOT IN FORCE for this pass,
	// because the operator set a retention window of 0 or less.
	//
	// Without it the report cannot tell its reader which of two opposite passes
	// it describes. MEASURED 2026-12-09 by driving the real Trim four ways, one
	// message each, and reading only the rendered line:
	//
	//   ttl 30d, message 1h old     kept 1, rotted 0, ...  (all ten zero)
	//   ttl 0,   message 1h old     kept 1, rotted 0, ...  BYTE-IDENTICAL
	//   ttl 30d, message 400d old   kept 0, rotted 1, ...
	//   ttl 0,   message 400d old   kept 1, rotted 0, ...  BYTE-IDENTICAL to row 1
	//
	// So "rotted 0" meant BOTH "rot ran and nothing was old enough" and "rot
	// never ran at all". The second reading is the one an operator acts on
	// wrongly: a 400-day-old message retained under a policy the user believes
	// is enforcing a 30-day window, reported on the same line as a healthy pass.
	// RetentionTextFor states the POLICY on the daemon's startup line; this field
	// makes the REPORT state whether that policy was applied to the pass it is
	// describing. Neither surface can answer for the other.
	AgeRotOff bool
}

// Lost reports whether this pass destroyed anything, which is the question a
// daemon log line is answering.
func (r TrimReport) Lost() bool {
	return r.Rotted > 0 || r.Undated > 0 || r.Dropped > 0 || r.Reclaimed > 0
}

// Repaired reports whether this pass REWROTE a record instead of destroying it.
// It is kept apart from Lost because "3 messages were destroyed" and "3
// timestamps were not credible and were re-stamped" are different events, and a
// single boolean would report the second as the first.
func (r TrimReport) Repaired() bool {
	return r.Future > 0 || r.Reencrypted > 0
}

// Preserved reports whether this pass kept, verbatim, lines it could not turn
// into a message.
//
// It is a THIRD class, neither a loss nor a repair: nothing was destroyed and
// nothing was rewritten, but the operator must still be told, because on every
// line at once this is what a wrong or rotated log key looks like -- the most
// urgent thing a mailbox can report. Before TrimReport.Dropped existed this
// case was loud only by accident: it was counted in Corrupt, and Lost() read
// Corrupt, so a wrong-key pass announced a LOSS it had not suffered.
// Reclaimed lines are excluded because those bytes really are gone, and they
// are already on the Lost side.
//
// THE SECOND PRESERVED CLASS WAS INVISIBLE HERE. This predicate read only
// `Unreadable`, and `Unreadable` counts the lines the key would NOT open. The
// other class -- a line this key DID open whose plaintext is not a Message
// (`Unparsed`) -- is preserved just as verbatim, and `RetentionTextFor` states
// that it is kept FOR EVER with no flag that reaches it. So the one class with
// no operator control at all was also the one class this predicate could not
// see.
//
// MEASURED 2026-12-22 on DESKTOP-V52NF2O, driving the real Trim over a log
// holding one live message and one line sealed under the SAME key whose
// plaintext was `not-json-but-the-key-opened-it`, at DefaultLogTTL:
//
//	report      kept 1, corrupt 1, dropped 0, unreadable 0, unparsed 1
//	bytes       266 -> 266  (the line is PRESERVED verbatim)
//	Preserved() false
//	trimAlertLine("mailbox:", rep)  ""
//
// Nothing was destroyed, nothing was rewritten, a recoverable record was kept
// and the daemon said NOTHING -- because the alert gate in cmd/spore asks
// Lost() || Repaired() || Preserved() and this pass answered false to all
// three. A pass that preserved an unreadable line was loud; a pass that
// preserved a readable-but-unparsable one was silent, and the silent one is
// the class no flag can bound.
//
// The two are counted apart rather than merged because their remedies differ
// (find the key vs fix the reader), but that is a reason to keep two COUNTS.
// It was never a reason for one of them to be absent from the predicate that
// decides whether a daemon speaks.
func (r TrimReport) Preserved() bool {
	return r.Unreadable-r.Reclaimed > 0 || r.Unparsed > 0
}

// String is the ONE rendering of a trim pass, so both daemon call sites state
// the same facts in the same words. Every count appears even when zero.
//
// THAT SENTENCE WAS FALSE FOR A TENTH FIELD. The count line carried nine of
// TrimReport's ten counters; `Unparsed` appeared in no clause at all.
// MEASURED 2026-12-04 on DESKTOP-V52NF2O by driving the real Trim over a log
// holding one live message and one line sealed with the SAME key whose
// plaintext was `not-json-but-the-key-opened-it`:
//
//	TrimReport     Unparsed=1, Corrupt=1, Dropped=0, Unreadable=0
//	rendered       "kept 1, rotted 0, undated 0, corrupt 1, dropped 0,
//	                unreadable 0, reclaimed 0, future 0, reencrypted 0"
//	bytes on disk  270 -> 270 (the line is PRESERVED verbatim)
//
// So the pass preserved a recoverable record and NOTHING on the operator's
// one surface said so. That is ABSENT published as ZERO on the axis this
// struct's own doc calls the reason it exists: Unparsed is the field that
// separates "the key opened this line and the plaintext was not a message"
// (recoverable -- keep the key, fix the reader) from "nothing could ever
// recover this" (accept the loss). `Corrupt` counts BOTH classes, so a pass
// that preserved a recoverable line rendered byte-identically to a pass that
// destroyed everything.
//
// Zero still appears, as the doc promises, so a reader can tell "no such
// lines" from "this build does not report the class".
func (r TrimReport) String() string {
	// EVERY COUNT APPEARS EVEN WHEN ZERO, and that sentence was FALSE until now.
	// MEASURED 2026-12-08 at 6da88a9: TrimReport{Kept: 3}.String() rendered
	//   "kept 3, rotted 0, undated 0, corrupt 0, unreadable 0"
	// -- five of this struct's eight counts. Future, Reclaimed and Reencrypted
	// appeared only as parentheticals, and only when NONZERO. So the one field
	// whose nonzero value means data was DESTROYED (Reclaimed) was absent from
	// the count line of every pass that destroyed nothing, and a reader could not
	// tell "reclaim did not run" from "reclaim ran and removed nothing". That is
	// the ABSENT-vs-ZERO defect this report exists to remove, sitting inside the
	// renderer written to remove it.
	//
	// The doc comment above promises it and the pin cited it, but the arm checked
	// four of the eight counts, so it could pass while three broke.
	s := fmt.Sprintf("kept %d, rotted %d, undated %d, corrupt %d, dropped %d, unreadable %d, "+
		"reclaimed %d, future %d, reencrypted %d, unparsed %d",
		r.Kept, r.Rotted, r.Undated, r.Corrupt, r.Dropped, r.Unreadable,
		r.Reclaimed, r.Future, r.Reencrypted, r.Unparsed)
	if r.NoLog {
		// Stated, not silent, and stated FIRST because it explains the ten
		// zeros that follow it: this pass examined nothing because there was
		// nothing to examine, and it deliberately left no file behind.
		s = "no log file existed, so no pass was made and none was created"
	}
	if r.AgeRotOff {
		// Stated as the POLICY OF THIS PASS, not as a zero, because every zero
		// below is ambiguous without it: rotted 0 reads as "nothing needed
		// rotting" when it may mean "nothing was ever considered".
		s += " (age rot was OFF for this pass: no message was examined against" +
			" the retention window, so rotted 0 means rot never ran, not that" +
			" nothing was old enough)"
	}
	if r.Future > 0 {
		s += fmt.Sprintf(" (future: %d record(s) were stamped ahead of this "+
			"machine's clock by more than %s, so no TTL could ever expire them; "+
			"they were re-stamped to the trim time and retention now applies)",
			r.Future, maxClockSkew)
	}
	if r.Reencrypted > 0 {
		s += fmt.Sprintf(" (reencrypted: %d of those kept message(s) were "+
			"sealed -- they are intact and readable with the key, but a text "+
			"editor can no longer recover them, which is what this pass changed)",
			r.Reencrypted)
	}
	if r.Undated > 0 {
		s += " (undated: retention cannot be applied to a record whose age is unknown, so it is not retained)"
	}
	if r.Unreadable > 0 {
		// The preservation claim covers only the lines that SURVIVED. When the
		// operator asked for reclaim, Unreadable and Reclaimed describe the same
		// lines from opposite sides, and a renderer that emitted both sentences
		// said of one set "they were PRESERVED" and "they were DESTROYED".
		if preserved := r.Unreadable - r.Reclaimed; preserved > 0 {
			s += fmt.Sprintf(" (unreadable: %d of those lines are shaped like sealed records but would not open under the key in force, so they were PRESERVED rather than dropped -- a wrong or rotated log key looks exactly like this, and rewriting the file would have destroyed them)",
				preserved)
		}
	}
	if r.Dropped > 0 {
		s += fmt.Sprintf(" (dropped: %d line(s) were neither a legacy plaintext record nor shaped like a sealed one, so nothing could ever have recovered them and they were REMOVED -- this is the only corrupt-line outcome that is a loss)",
			r.Dropped)
	}
	if r.Unparsed > 0 {
		// PRESERVED, and stated as its own outcome. These lines opened under
		// this key, so the bytes are good and the READER is what failed:
		// nothing was destroyed and nothing needs a new key.
		s += fmt.Sprintf(" (unparsed: %d line(s) DECRYPTED under the key "+
			"in force and their plaintext was not a message, so they were "+
			"PRESERVED verbatim -- the bytes are recoverable and the fault is "+
			"in the reader, not the key; this is a preservation, not a loss)",
			r.Unparsed)
	}
	if r.Reclaimed > 0 {
		s += fmt.Sprintf(" (reclaimed: %d sealed-shaped line(s) would not open under the key in force and were DESTROYED because reclaim-unreadable is on -- if that key was merely rotated, those bytes are now unrecoverable)",
			r.Reclaimed)
	}
	return s
}

// Trim rewrites the log, dropping (a) messages older than ttl, (b) messages
// whose age cannot be proven, and (c) any corrupt lines, and re-encrypting
// surviving LEGACY plaintext lines. Returns the number of messages kept.
// Atomic via temp-file + rename.
//
// AN UNDATED MESSAGE IS DROPPED WHEN A TTL IS IN FORCE. A legacy line written
// before received_at existed decodes with ReceivedAt == 0, and the old age
// test read that as "too young to rot" -- so any undated line survived every
// Trim forever, whatever the TTL. MEASURED: a legacy line
//
//	{"kind":"text","txid":"undated-ancient","text":"no timestamp at all"}
//
// survived Trim at a 30-day TTL with now advanced a full YEAR past the write,
// and it is still re-encrypted and served by All(). That falsifies the
// "messages rot" claim (audit H5, roadmap P0-5) for exactly the oldest lines
// on disk: a retention policy that cannot say how old a record is must not
// retain it. ttl <= 0 still disables AGE-BASED rot entirely, because that is the
// user explicitly opting out -- and then no message is dropped or counted FOR
// AGE. That qualifier is load-bearing and was absent here until 2026-12-14: this
// sentence read "nothing is dropped or counted", which a real Trim at ttl 0
// falsifies by destroying an unrecoverable line (Dropped 1, Lost() true) and
// re-sealing surviving plaintext (Reencrypted 1). Only the age loop is gated on
// ttl > 0; the corrupt-line and legacy-migration paths are not, and must not be,
// because a garbage line nothing can recover and a plaintext line the user asked
// to compost do not become more recoverable for the rot being off. See
// RetentionText, which states the residue on the operator surface.
func (l *MessageLog) Trim(now time.Time, ttl time.Duration) (TrimReport, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// NO LOG IS NOT AN EMPTY LOG, AND A PASS MUST NOT CREATE ONE.
	//
	// readAllSplit answers "no file" with an empty read, which is correct for
	// a READER: there is nothing to read. A trim is a REWRITE, and the code
	// below cannot tell the two states apart from `all` alone -- so it opened
	// the temp file, wrote nothing, and renamed it over a path that had never
	// existed. Measured shape and the full argument live on TrimReport.NoLog.
	//
	// Checked with Stat rather than folded into readAllSplit so the reader
	// keeps its own meaning: reading an absent log is genuinely empty, and
	// only the rewrite has to know the difference.
	_, statErr := os.Stat(l.path)
	if os.IsNotExist(statErr) {
		// The in-memory view already describes an absent log (readAllSplit
		// zeroes every counter for this case), but the counts are taken from
		// this same pass so a caller cannot read a stale field. No file is
		// created, nothing is renamed, and NoLog says which of the two states
		// this was.
		l.index = map[string]bool{}
		l.corrupt = 0
		l.legacy = 0
		l.unreadableLines = 0
		l.unparsedLines = 0
		l.destroyedLines = 0
		l.legacyKeys = map[string]bool{}
		return TrimReport{NoLog: true}, nil
	} else if statErr != nil {
		// A log that exists and cannot be examined is NOT "no log": the
		// bytes may still be there under a permission the process lost, and
		// rewriting from an empty read would destroy them. Same rule the
		// wrong-key case already enforces.
		return TrimReport{}, statErr
	}
	all, pres, err := l.readAllSplit()
	if err != nil {
		return TrimReport{}, err
	}
	// The corrupt count THIS PASS READ, captured before the rewrite below
	// updates the live field. The report must describe the pass, not the file
	// the pass left behind.
	corruptRead := l.corrupt
	// Read from the SAME pass that produced `all`, so the count describes the
	// file this trim is about to rewrite and not a later re-read.
	// How many of the legacy plaintext lines were actually SEALED is
	// computed from what SURVIVES, below -- never from how many were
	// read. Reading it off `l.legacy` here is what let a rotted
	// plaintext line be reported as a sealed one.
	cut := now.Add(-ttl).Unix()
	var kept []Message
	// The loss counters and the delivery index are COMPUTED here and COMMITTED
	// only after the rename that makes them true. Mutating them in place was a
	// defect: a trim that failed to write (a full disk, an unrenamable temp
	// file) returned an error while leaving the index describing a log that was
	// never written -- every message it "dropped" was still on disk and no
	// longer reported by Has, so a redelivery of one appended a DUPLICATE line
	// under a delivery key the log already held. A trim that fails must leave
	// the log exactly as it found it, in memory as well as on disk.
	undated := 0
	rotted := 0
	future := 0
	index := map[string]bool{}
	for _, m := range all {
		if ttl > 0 {
			if m.ReceivedAt <= 0 {
				undated++
				continue // age unprovable: a TTL that cannot be applied is not a TTL
			}
			if m.ReceivedAt > now.Add(maxClockSkew).Unix() {
				// A stamp AHEAD of this machine's clock is the same problem from the
				// other side: the age test `ReceivedAt < cut` can never fire, so the
				// record was retained for ever, whatever the TTL. MEASURED 2026-12-05
				// at 670d01ee: a record stamped a century ahead survived a full YEAR
				// of trims under a 30-day TTL while the fresh message beside it rotted
				// -- unreachable retention, the exact bound P0-5 forbids.
				//
				// CLAMPED rather than dropped, and that is the deliberate difference
				// from the undated case above. ReceivedAt is stamped by THIS process
				// (mailbox.Deliver sets time.Now()), so an implausible stamp means the
				// local clock moved, not that the message is illegitimate. Destroying
				// live mail because the clock was wrong is worse than bounding it: the
				// rewrite re-stamps the record to now, retention applies from here,
				// and the count says how many were repaired instead of losing them.
				future++
				m.ReceivedAt = now.Unix()
			} else if m.ReceivedAt < cut {
				rotted++
				continue // rotted
			}
		}
		kept = append(kept, m)
		index[keyOf(m)] = true
	}
	// The sealed count is the INTERSECTION of "was legacy plaintext" and
	// "survived this pass". A line this same trim dropped for age had
	// its plaintext destroyed, not sealed, and it is already counted in
	// Rotted/Undated -- reporting it here would describe one event as
	// two opposite ones.
	reencrypted := 0
	for _, m := range kept {
		if l.legacyKeys[keyOf(m)] {
			reencrypted++
		}
	}
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return TrimReport{}, err
	}
	for _, m := range kept {
		plain, merr := json.Marshal(m)
		if merr != nil {
			f.Close()
			os.Remove(tmp)
			return TrimReport{}, merr
		}
		line, serr := l.sealLine(plain)
		if serr != nil {
			f.Close()
			os.Remove(tmp)
			return TrimReport{}, serr
		}
		if _, werr := f.Write(append(line, '\n')); werr != nil {
			f.Close()
			os.Remove(tmp)
			return TrimReport{}, werr
		}
	}
	// Unreadable lines go back out VERBATIM unless the operator asked for them
	// to be reclaimed. They are not messages (nothing could decode them, so they
	// are absent from kept) and they are not garbage either (they have a sealed
	// record's shape), so a DEFAULT trim must not be the thing that deletes
	// them. When reclaimUnreadable is set they are dropped and COUNTED, because
	// a log that keeps every unreadable line for ever is not compostable and
	// P0-5 requires the user to hold the control.
	reclaimed := 0
	if l.reclaimUnreadable {
		reclaimed = len(pres.unreadable)
	} else {
		for _, raw := range pres.unreadable {
			if _, werr := f.Write(append(raw, '\n')); werr != nil {
				f.Close()
				os.Remove(tmp)
				return TrimReport{}, werr
			}
		}
	}
	// Decryptable-but-unparsable lines go back out UNCONDITIONALLY, and
	// deliberately not through the reclaim switch above: the operator
	// armed that flag against lines their key would not open, and these
	// opened. Nothing else in this pass can recover them either, so a
	// default trim -- or a reclaim trim -- must not be the thing that
	// destroys them.
	for _, raw := range pres.unparsed {
		if _, werr := f.Write(append(raw, '\n')); werr != nil {
			f.Close()
			os.Remove(tmp)
			return TrimReport{}, werr
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return TrimReport{}, err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		os.Remove(tmp)
		return TrimReport{}, err
	}
	// The log on disk has changed; only now do the in-memory views follow.
	//
	// ALL of them, which is what this comment always claimed and what the code
	// did not do. `corrupt` and `legacy` describe "the lines seen on the last
	// full read", and Trim has just REWRITTEN the file underneath them.
	//
	// MEASURED 2026-12-11 over a log holding three sealed-shaped lines no key
	// in force could open, with reclaim-unreadable ON:
	//
	//      before Trim          CorruptLines() = 3
	//      TrimReport           reclaimed 3, file rewritten
	//      file bytes           0
	//      immediately after    CorruptLines() = 3      <- describes a file with
	//                                                      no lines in it
	//
	// So for a window between the trim and the next read, the public accessor
	// answered a question about a file that no longer existed. That window is
	// currently unobservable from the CLI because every surface (mailbox list,
	// mailbox get) calls List() first and List() -> All() -> readAllSplit()
	// recomputes the field, which is exactly why this survived: a stale value
	// behind a self-correcting reader is invisible until some caller reads the
	// accessor first. `l.legacy` had the same problem and no caller at all.
	//
	// The values below are what a fresh readAllSplit of the file just written
	// WOULD compute, so the in-memory state now equals the disk instead of
	// predicting it:
	//   - unreadable lines written back verbatim are still corrupt (preserve)
	//   - unreadable lines dropped are gone, so nothing is corrupt (reclaim)
	//   - every surviving legacy plaintext line was re-sealed above, so no
	//     legacy line remains on disk
	l.index = index
	l.undated = undated
	l.rotted = rotted
	l.future = future
	l.legacy = 0
	// An unparsable line SURVIVES every pass, so it stays corrupt whether
	// or not reclaim is on; only the sealed-shaped class can be dropped.
	if l.reclaimUnreadable {
		l.corrupt = len(pres.unparsed)
	} else {
		l.corrupt = len(pres.unreadable) + len(pres.unparsed)
	}
	// THE SPLIT HAS TO FOLLOW THE TOTAL, or the accessor pair contradicts
	// itself the moment anyone trims. `corrupt` was given its post-rewrite value
	// here and the three classes were left describing the file BEFORE the pass:
	// after a reclaim trim, `CorruptBreakdown` would report 3 destroyed lines
	// against a total of 0 -- the same stale-value-behind-a-self-correcting
	// -reader shape the comment above records, one field over. Derived from the
	// same `pres` the total is derived from, so the two cannot disagree:
	//   - destroyed lines are NEVER written back, so none remain after any pass
	//   - unreadable lines survive verbatim unless reclaim dropped them
	//   - unparsed lines survive unconditionally (see the write-back above)
	l.destroyedLines = 0
	if l.reclaimUnreadable {
		l.unreadableLines = 0
	} else {
		l.unreadableLines = len(pres.unreadable)
	}
	l.unparsedLines = len(pres.unparsed)
	// The REPORT still describes THE PASS, from the count readAllSplit made
	// before this rewrite, so Corrupt and Dropped keep the meanings every
	// existing consumer and pin rely on. Only the in-memory state changes; the
	// report is the record of what the pass did, not of the file it left.
	return TrimReport{Kept: len(kept), Rotted: rotted, Undated: undated,
		Future: future, Corrupt: corruptRead,
		// Stated on the report itself, so a pass that never examined a single
		// message for age cannot be read as one that examined them all and
		// found every one of them young.
		AgeRotOff: ttl <= 0,
		// An unparsable line is PRESERVED, so it must not be counted as a
		// destruction: Dropped is the count of lines this pass really did
		// make unrecoverable.
		Dropped:    corruptRead - len(pres.unreadable) - len(pres.unparsed),
		Unreadable: len(pres.unreadable),
		Unparsed:   len(pres.unparsed),
		Reclaimed:  reclaimed, Reencrypted: reencrypted}, nil
}

// sealLine encrypts one JSON line: base64(nonce(24) || XChaCha20 ct).
func (l *MessageLog) sealLine(plain []byte) ([]byte, error) {
	nonce := make([]byte, l.aead.NonceSize())
	if _, err := io.ReadFull(randReader, nonce); err != nil {
		return nil, err
	}
	ct := l.aead.Seal(nil, nonce, plain, nil)
	line := make([]byte, 0, len(nonce)+len(ct))
	line = append(line, nonce...)
	line = append(line, ct...)
	enc := make([]byte, base64.StdEncoding.EncodedLen(len(line)))
	base64.StdEncoding.Encode(enc, line)
	return enc, nil
}

// openLine decrypts one base64 line. ok=false if it is not an encrypted line
// (legacy plaintext or corrupt — the caller decides by trying JSON).
func (l *MessageLog) openLine(line []byte) (plain []byte, ok bool) {
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(line)))
	n, err := base64.StdEncoding.Decode(raw, line)
	if err != nil || n < l.aead.NonceSize()+16 {
		return nil, false
	}
	raw = raw[:n]
	nonce, ct := raw[:l.aead.NonceSize()], raw[l.aead.NonceSize():]
	pt, err := l.aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, false
	}
	return pt, true
}

// readAll loads and decrypts every line, rebuilding the index. Legacy
// plaintext JSON lines are accepted (migration); anything else corrupt is
// skipped and counted — never fatal.
func (l *MessageLog) readAll() ([]Message, error) {
	msgs, _, err := l.readAllSplit()
	return msgs, err
}

// readAllSplit is readAll plus the raw bytes of every line that is shaped
// like a sealed record but would not open under the key in force.
//
// WHY A SEPARATE RETURN AND NOT JUST A COUNTER. openLine answers ok=false for
// three different states that need three different responses: a legacy
// plaintext line (accepted, re-encrypted); garbage that is neither base64 nor
// JSON (corrupt, may be dropped); and a line that IS base64-shaped to the
// minimum sealed length and still fails AEAD -- which is byte-for-byte what a
// WRONG OR ROTATED LOG KEY looks like, on every line at once.
//
// Lumping the third into the second made a lost key fatal. Trim rebuilt
// messages.log from readAll's output, so a trim run under the wrong key
// rewrote the file from an empty read, reported the whole mailbox as merely
// 'skipped' corruption, and destroyed it. MEASURED 2026-12-04 on a 5-message
// log opened with a different 32-byte scalar: Trim returned NO error and
// 'kept 0, rotted 0, undated 0, corrupt 5'; lines went 5 -> 0; and All()
// under the RIGHT key then returned 0 messages.
func (l *MessageLog) readAllSplit() ([]Message, preservedLines, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			l.index = map[string]bool{}
			l.corrupt = 0
			l.legacy = 0
			l.unreadableLines = 0
			l.unparsedLines = 0
			l.destroyedLines = 0
			l.legacyKeys = map[string]bool{}
			return nil, preservedLines{}, nil
		}
		return nil, preservedLines{}, err
	}
	defer f.Close()
	var out []Message
	var pres preservedLines
	l.index = map[string]bool{}
	l.corrupt = 0
	l.unreadableLines = 0
	l.unparsedLines = 0
	l.destroyedLines = 0
	l.legacy = 0
	l.legacyKeys = map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 32*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		plain, ok := l.openLine(line)
		if !ok {
			// Legacy plaintext JSON line (pre-encryption log): accept and
			// index it — Trim will re-encrypt it.
			var legacy Message
			if json.Unmarshal(line, &legacy) == nil {
				out = append(out, legacy)
				l.index[keyOf(legacy)] = true
				l.legacy++
				l.legacyKeys[keyOf(legacy)] = true
				continue
			}
			if sealedShaped(line, l.aead.NonceSize()) {
				// Shaped like a record, and this key will not open it.
				// PRESERVE the bytes: Trim rewrites this file.
				pres.unreadable = append(pres.unreadable, append([]byte(nil), line...))
				l.corrupt++
				l.unreadableLines++
				continue
			}
			l.destroyedLines++
			l.corrupt++ // neither encrypted nor valid JSON: skip, don't fail
			continue
		}
		var m Message
		if err := json.Unmarshal(plain, &m); err != nil {
			// THE KEY OPENED THIS LINE AND THE PLAINTEXT IS NOT A MESSAGE.
			//
			// This branch used to drop the line from BOTH `out` and
			// `unreadable`, so Trim destroyed it and TrimReport.Dropped
			// rendered it as "neither a legacy plaintext record nor shaped
			// like a sealed one, so nothing could ever have recovered
			// them". That sentence is FALSE for these bytes: AEAD just
			// authenticated them under the key in force, so the plaintext
			// is available RIGHT NOW and the only thing that failed is our
			// reading of a record written by another schema. MEASURED
			// 2026-12-22 on a live message plus one line sealed with the
			// SAME key whose plaintext was `not-json-but-the-key-opened-it`:
			//
			//     before      246 B
			//     TrimReport  kept 1, corrupt 1, dropped 1, unreadable 0
			//     rendering   "...nothing could ever have recovered them"
			//     after       149 B  <- the recoverable line is GONE
			//
			// while the same log carrying a line sealed under a DIFFERENT
			// key reported dropped 0, unreadable 1, preserved true and kept
			// every byte for ever. So the class that was provably
			// recoverable was destroyed and the class that was provably
			// NOT recoverable was retained indefinitely, which inverts
			// both halves of P0-5 at once.
			//
			// Preserved verbatim, and NOT reclaimed: -reclaim-unreadable is
			// documented as dropping lines that "will not open under the
			// current -log-key", and these DID open. Extending a
			// destructive flag past the population it names would be the
			// same defect it was written to avoid.
			pres.unparsed = append(pres.unparsed, append([]byte(nil), line...))
			l.corrupt++
			l.unparsedLines++
			continue
		}
		out = append(out, m)
		l.index[keyOf(m)] = true
	}
	return out, pres, sc.Err()
}

// CorruptLogBreakdown splits CorruptLogLines into the three populations it
// sums, because their remedies are opposite: a destroyed line is gone, an
// unreadable line needs the RIGHT KEY, and an unparsed line needs a fixed
// READER while its plaintext sits recoverable on disk. A surface that shows
// only the total tells the operator three different things at once and
// therefore gives them no next step.
func (m *Mailbox) CorruptLogBreakdown() (destroyed, unreadable, unparsed, total int) {
	return m.log.CorruptBreakdown()
}

// THIS LIVES IN log.go ON PURPOSE. The mailbox-package control arms run with
// an OVERLAY that reverts this file to a pre-fix blob, and a control that dies
// of a build error has measured nothing. Putting the Mailbox-level accessor
// here means it vanishes with the MessageLog method it wraps, so mailbox.go
// never calls a symbol the overlay removed. MEASURED 2026-12-10: with the
// accessor in mailbox.go instead, two existing by-value arms failed with
// `m.log.CorruptBreakdown undefined` -- they were measuring my placement, not
// the tree.
// sealedShaped reports whether line is SHAPED like a sealed record: standard
// base64 that decodes to at least a nonce and an AEAD tag, which is the length
// below which openLine answers ok=false without ever calling Open.
//
// It deliberately does NOT ask whether the record OPENS. That question has one
// answer for the entire file when the key is wrong, and no answer at all for a
// damaged line -- so a caller that used it to decide what to DELETE would
// delete everything a wrong key touched.
func sealedShaped(line []byte, nonceSize int) bool {
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(line)))
	n, err := base64.StdEncoding.Decode(raw, line)
	if err != nil {
		return false
	}
	return n >= nonceSize+16
}

// randReader is indirected for tests.
var randReader io.Reader = rand.Reader
