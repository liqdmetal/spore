package mailbox

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// bearerScheme is the Authorization scheme accepted by an auth-gated mailbox.
const bearerScheme = "Bearer "

// maxBodyBytes caps a /put body. Bodies are content-addressed ciphertext
// (XChaCha20 output); a realistic envelope is a few KB. 64 MiB is generous
// headroom and bounds the memory a single request can force us to read and
// hash. A var (not const) so tests can shrink it.
var maxBodyBytes = 64 << 20

// Handler returns the HTTP surface for a mailbox:
//
//	PUT    /put/{cidhex}     body = raw ciphertext, X-Burn-Deadline: unix sec
//	                          (sender pushes the body so the mailbox holds it
//	                          before/without the pointer arriving; the body is
//	                          verified to hash to cid). 200 ok | 400 bad cid |
//	                          400 body sha256 != cid.
//	GET    /body/{cidhex}     200 body | 404 not found | 410 expired (peer pull)
//	DELETE /body/{cidhex}     remove a stored body
//	GET    /list              JSON array of decrypted messages (newest first)
//	GET    /get/{cid-or-txid} JSON single message | 404
func (m *Mailbox) Handler() http.Handler {
	return m.handler("")
}

// HandlerToken returns the same HTTP surface, but gated behind a shared-secret
// Bearer token. Every request must carry `Authorization: Bearer <token>` (or it
// is refused with 401 before dispatch), so a hosted mailbox a phone reaches
// over the internet is only readable/writable by parties that hold the secret.
// The token is compared in constant time (crypto/subtle) to blunt timing
// attacks. An empty token means "no auth" (open) — Handler() is that case.
func (m *Mailbox) HandlerToken(secret string) http.Handler {
	return m.handler(secret)
}

// handler is the routing mux behind Handler/HandlerToken. When secret is
// non-empty the mux is wrapped in an auth middleware enforcing the Bearer token
// on every route (/put, /body, /list, /get). Empty secret = open handler.
func (m *Mailbox) handler(secret string) http.Handler {
	// Prekey pops are rate-limited per client IP (audit M1): on a tokenless
	// mailbox this is the only brake on an anonymous drainer exhausting the
	// single-use bundle batch. When secret is set the bearer gate already
	// limits who can reach the route at all; the limiter still applies but a
	// token-holder's senders share the budget — tune with the vars in	// ratelimit.go if a high-volume hosted deployment needs more headroom.
	// NOTE: one limiter is created per handler() call; hold Handler() and
	// HandlerToken() for the process lifetime (as every caller does) so the
	// budget persists across requests.
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/put/"):
			cid, ok := parseCID(w, strings.TrimPrefix(path, "/put/"))
			if !ok {
				return
			}
			m.handlePut(w, r, cid)
		case strings.HasPrefix(path, "/body/"):
			cid, ok := parseCID(w, strings.TrimPrefix(path, "/body/"))
			if !ok {
				return
			}
			if r.Method == http.MethodPut {
				m.handlePut(w, r, cid)
				return
			}
			m.handleBody(w, r, cid)
		case path == "/prekey":
			m.prekeyLimited(w, r)
		case path == "/prekey-batch":
			m.handlePrekeyBatch(w, r)
		case path == "/list":
			m.handleList(w, r)
		case strings.HasPrefix(path, "/get/"):
			m.handleGet(w, r, strings.TrimPrefix(path, "/get/"))
		default:
			http.NotFound(w, r)
		}
	})
	if secret == "" {
		return inner
	}
	want := []byte(secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, bearerScheme) ||
			subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, bearerScheme)), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// prekeyLimited applies the per-IP pop budget to GET /prekey (audit M1).
// PUT /prekey — the owner publishing their own bundle — is never limited:
// on a tokenless mailbox the owner is typically localhost and throttling
// their publish would be pure friction.
func (m *Mailbox) prekeyLimited(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !m.prekeyLimiter.allow(time.Now(), host) {
			http.Error(w, "prekey rate limit exceeded; retry later", http.StatusTooManyRequests)
			return
		}
	}
	m.handlePrekey(w, r)
}

func parseCID(w http.ResponseWriter, hexcid string) ([32]byte, bool) {
	raw, err := hex.DecodeString(hexcid)
	if err != nil || len(raw) != 32 {
		http.Error(w, "bad cid", http.StatusBadRequest)
		return [32]byte{}, false
	}
	var cid [32]byte
	copy(cid[:], raw)
	return cid, true
}

// handlePut stores a sender-pushed ciphertext body. Content-addressed: the
// body must hash to the requested cid or it is rejected (400), so a sender can
// never plant a wrong body under a cid the recipient's pointer will reference.
func (m *Mailbox) handlePut(w http.ResponseWriter, r *http.Request, cid [32]byte) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(&io.LimitedReader{R: r.Body, N: int64(maxBodyBytes) + 1})
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		// Oversized body: reject explicitly instead of silently truncating a
		// too-long body and hashing only its prefix. The old LimitReader+1 read
		// would misreport an oversized body as a CID mismatch (400) and was
		// ambiguous about what the real cap was.
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if crypto.CID(body) != cid {
		http.Error(w, "body sha256 != cid", http.StatusBadRequest)
		return
	}
	deadline := time.Time{}
	// A PRESENT, UNREADABLE RETENTION REQUEST IS NOT AN ABSENT ONE.
	//
	// This block read the header with `Get` and then `if err == nil`, so every
	// state it could not parse FELL THROUGH to the zero time -- and a zero
	// deadline is the store's "never burns" record (`PutBody` documents it: "If
	// deadline is zero the body never burns"). A sender's typo therefore
	// promoted a reaped body into permanent storage, silently, with a 200.
	//
	// MEASURED 2026-12-09 on DESKTOP-V52NF2O by driving this real handler over a
	// fresh mailbox dir and reading the store's own deadline records off disk:
	//
	//   X-Burn-Deadline        status  .exp written  (re)ap
	//   absent                 200     "0"           never  <- stated policy
	//   "not-a-number"         200     "0"           never  <- THE DEFECT
	//   "   "                  200     "0"           never  <- THE DEFECT
	//   "0"                    200     "0"           never  <- asked for
	//   "-1"                   200     "-1"          immediately expired
	//   "4102444800" (year 2100) 200  "4102444800"  74 years out, uncapped here
	//
	// So the surface that exists to hold ciphertext until a stated burn could be
	// handed a retention request it did not understand and answered by keeping
	// the bytes for ever. That falsifies the compost half of the data-at-rest
	// bar: nothing in the tree ever reports it, and no reaper can ever find the
	// body again, because `Reap` discovers candidates by globbing `*.exp` and a
	// "0" there means no deadline.
	//
	// The two states are now separated the way this file separates every other
	// pair: an ABSENT header still means no deadline asked for (the documented
	// `PutBody` contract, unchanged), and a header that is PRESENT and cannot be
	// read is REFUSED with the reason named, because "I could not read your
	// retention request" must never become "I will keep it for ever".
	//
	// Reachability: every in-tree producer formats an integer
	// (`relay/client.go`, `relay/relay.go`, `cmd/liveevmsend/main.go` all use
	// FormatInt/FormatUint), so no caller is broken by the refusal.
	if vals, present := r.Header[http.CanonicalHeaderKey("X-Burn-Deadline")]; present && len(vals) > 0 {
		hdr := strings.TrimSpace(vals[0])
		if hdr == "" {
			http.Error(w, "X-Burn-Deadline is present but empty; omit the header "+
				"to ask for no deadline, or send integer unix seconds",
				http.StatusBadRequest)
			return
		}
		sec, perr := strconv.ParseInt(hdr, 10, 64)
		if perr != nil {
			http.Error(w, "X-Burn-Deadline is not integer unix seconds; omit the "+
				"header to ask for no deadline", http.StatusBadRequest)
			return
		}
		deadline = time.Unix(sec, 0)
	}
	if err := m.st.Put(cid, body, deadline); err != nil {
		// A DEADLINE THE STORE CANNOT HOLD IS A BAD REQUEST, NOT A SERVER FAULT.
		// Returning 500 would blame the mailbox for a value the CLIENT chose,
		// and the client is the one party that can fix it. MEASURED through
		// this handler before the store grew the refusal: `X-Burn-Deadline:
		// -9223372036854775808` answered 200, and `GET /body` then answered 200
		// for ever -- a request to burn immediately stored immortal ciphertext.
		if errors.Is(err, store.ErrDeadlineUnrepresentable) {
			http.Error(w, "X-Burn-Deadline is outside the range the retention "+
				"records can hold; omit the header to ask for no deadline, or "+
				"send a nearer unix-seconds value", http.StatusBadRequest)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Mailbox) handleBody(w http.ResponseWriter, r *http.Request, cid [32]byte) {
	switch r.Method {
	case http.MethodGet:
		body, err := m.st.Get(cid)
		// A SUBSTRATE THAT ANSWERS IS NOT A SUBSTRATE THAT ANSWERED CORRECTLY.
		//
		// This leg wrote whatever the store returned. The /put leg above has
		// always checked `crypto.CID(body) != cid` (400), and every remote
		// substrate verifies on its own read leg, but the surface a peer
		// actually pulls from did not -- so the one path a recipient uses to
		// collect its mail was the one path that never checked the bytes
		// against the cid it asked for.
		//
		// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real mb.Handler()
		// with a MemStore swapped in (MemStore verifies nothing on Put or Get):
		//
		//   store contents for cid C   GET /body/C           hashes_to_cid
		//   the true body              200 + the true body  true
		//   a body written under C    200 + THE LIE         false
		//
		// A recipient that accepts a body not hashing to the cid it requested
		// is trusting storage to be honest about identity, which is the one
		// thing content addressing exists to remove. The refusal is 500, not
		// 404: the pointer exists and the store answered, so the fault is ours
		// (or the substrate's), and the caller's remedy -- fetch again, ask
		// another peer -- is not "this message never existed".
		if err == nil {
			if actual := crypto.CID(body); actual != cid {
				// The cause is named on a machine-readable surface for the
				// same reason the skipped-lines header exists: a bare 500
				// cannot tell a hash mismatch from a store fault, and the two
				// have different remedies.
				w.Header().Set("X-Spore-Cause", "body-mismatch")
				http.Error(w, "stored body does not hash to its cid", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(body)
			return
		}
		// ERRORS ARE MATCHED BY IDENTITY HERE, AND A WRAPPED SENTINEL IS NOT
		// THE SENTINEL. `switch err { case store.ErrNotFound: }` compares
		// interface values, so a substrate that wraps the sentinel falls to
		// default and reports a missing body as a server fault.
		//
		// MEASURED 2026-12-06 through the same handler with a store returning
		// fmt.Errorf("%w", store.ErrNotFound): status 500,
		// body="substrate: store: not found", where 404 is the contract. The
		// sibling header path above already uses errors.Is; this leg did not.
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.NotFound(w, r)
		case errors.Is(err, store.ErrExpired):
			http.Error(w, "expired", http.StatusGone)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	case http.MethodDelete:
		// A DELETE THAT ERASED NOTHING IS NOT A DELETION, and this arm answered
		// 200 for both.
		//
		// The GET leg six lines up maps `store.ErrNotFound` to 404; this leg
		// swallowed the SAME sentinel and wrote 200. Two arms of one function
		// giving opposite answers about one condition is the ABSENT-vs-ZERO
		// class this package keeps closing, sitting in the pair of handlers an
		// operator uses to collect and compost mail.
		//
		// MEASURED 2026-12-07 on DESKTOP-V52NF2O through the real mb.Handler()
		// over httptest, with a body stored under the second call:
		//
		//   DELETE /body/<cid>  cid never stored          200 ""
		//   DELETE /body/<cid>  cid present, removed      200 ""
		//   DELETE /body/<cid>  the SAME cid again        200 ""
		//
		// So "I erased your ciphertext" and "there was never anything here" are
		// byte-identical answers, and a caller cannot tell a successful compost
		// from a typo'd cid or an already-reaped body. That is not pedantry in
		// this repo: `cmd/spore/doctorlive.go` reports a PUT/GET/DELETE probe as
		// "round-trip clean" off this call, so the 200 was the difference between
		// a verified erase and an instrument that could not fail.
		//
		// 404 is the answer the CLIENT ALREADY EXPECTS. `store.HTTPStore.Delete`
		// accepts `StatusOK` OR `StatusNotFound` and treats both as success, so
		// the wire contract was written for 404-on-absent and only the server leg
		// never emitted it. Nothing downstream breaks: relaystore accepts 200 or
		// 404 too, and doctorlive's client turns either into a nil error.
		//
		// 200 still means ERASED, so the one surface that must keep failing loudly
		// -- a store that could not remove the bytes -- keeps its 500 above.
		if err := m.st.Delete(cid); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// skippedLinesHeader names, on a MACHINE-READABLE surface, how many log lines
// the read path could not decrypt or parse and therefore skipped.
//
// A LIST OF SURVIVORS IS NOT A LIST OF THE LOG, and until this header existed the
// JSON surface could not say so. MEASURED 2026-12-13 on DESKTOP-V52NF2O by
// driving the real handler over a mailbox holding ONE live message plus two
// unopenable lines (one sealed-shaped under another key, one neither base64 nor
// JSON):
//
//	GET /list  ->  status 200, Content-Length 200, ONE message, no other header
//	CorruptLogBreakdown ->  destroyed 1, unreadable 1, unparsed 0, total 2
//
// So a client with two lost records was told, with a 200 and a well-formed body,
// that it holds one message and nothing else. `mailbox list` on this box already
// prints "N log line(s) could not be decrypted or parsed and were skipped; this
// list shows N message(s), which is not the whole log" -- the count exists, the
// CLI renders it, and the surface a program reads had no path to it at all.
//
// A HEADER RATHER THAN A BODY CHANGE, deliberately: the body is a bare JSON
// array of Message, http_test.go decodes it into []Message, and any client in the
// wild does the same. Wrapping it in an envelope to carry a count would break
// every one of them to report a fact about what is NOT in the array -- so the
// array keeps its shape and the count travels beside it.
//
// ABSENT IS NOT ZERO. The header is set ONLY when lines were skipped, so a clean
// log sends no header at all and a client can tell "nothing was skipped" from
// "this server does not report".
const skippedLinesHeader = "X-Spore-Skipped-Lines"

// skippedBreakdownHeader carries the three-population split beside the total,
// because the total alone has no next step: a destroyed line is gone, an
// unreadable one needs the RIGHT KEY, and an unparsed one needs a fixed READER
// while its plaintext still sits on disk. Same reason CorruptBreakdown exists.
const skippedBreakdownHeader = "X-Spore-Skipped-Breakdown"

// corruptBreakdownOf reads Mailbox.CorruptLogBreakdown THROUGH REFLECTION, and
// the reason is not style: that accessor lives in log.go, and this package's
// negative controls run with an OVERLAY that reverts log.go to a pinned pre-fix
// blob. A direct call therefore does not merely fail the control's assertion --
// it stops the whole package COMPILING against the pre-fix tree, so all five
// existing by-value controls reported "the control failed to COMPILE ... so it
// measured nothing".
//
// MEASURED 2026-12-13 on DESKTOP-V52NF2O: with a direct call at this site, the
// mailbox package's five overlay controls (TestThePreFixTreeDestroysADecryptable
// Line and four siblings) failed with
//
//	internal/mailbox/http.go:251:43: m.CorruptLogBreakdown undefined
//
// against the reverted tree. log.go's own comment states the rule for the
// Mailbox-level accessor; this is the same rule one surface further out, so the
// HTTP layer asks for the method instead of naming it.
//
// A tree WITHOUT the accessor is not an error: it publishes the total header and
// omits the split, which is exactly what the pre-fix tree could say.
func corruptBreakdownOf(m *Mailbox) (destroyed, unreadable, unparsed int, ok bool) {
	method := reflect.ValueOf(m).MethodByName("CorruptLogBreakdown")
	if !method.IsValid() || method.Type().NumIn() != 0 || method.Type().NumOut() != 4 {
		return 0, 0, 0, false
	}
	out := method.Call(nil)
	values := make([]int, 0, 4)
	for _, v := range out {
		if v.Kind() != reflect.Int {
			return 0, 0, 0, false
		}
		values = append(values, int(v.Int()))
	}
	return values[0], values[1], values[2], true
}

func (m *Mailbox) handleList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	msgs, err := m.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// AFTER List(), so the counts describe the read that produced this body.
	// Read before it, they would describe the PREVIOUS read of the file.
	if n := m.CorruptLogLines(); n > 0 {
		w.Header().Set(skippedLinesHeader, strconv.Itoa(n))
		if d, u, p, ok := corruptBreakdownOf(m); ok {
			w.Header().Set(skippedBreakdownHeader, fmt.Sprintf(
				"destroyed=%d;unreadable=%d;unparsed=%d", d, u, p))
		}
	}
	// AFTER List(), for the same reason the skip counts are: the counts must
	// describe the read that produced THIS body.
	stateUndatedRetentionAt(w, msgs, m.logTTL)
	// BAR 2 ON THE SURFACE A PROGRAM READS. `spore mailbox list` states a
	// signer-attribution tally (attributionTally, cmd/spore/mailboxcmd.go) and
	// this handler stated nothing: a verified signed envelope and an injected
	// unsigned payload were indistinguishable in the array. Same rule as the
	// neighbouring headers -- counts beside the array, never in place of it.
	stateAttribution(w, msgs)
	stateNativeFormat(w, msgs)
	// WHETHER ANY OF THAT WAS ENFORCED. Every header above describes a RECORD;
	// this one states the mode those records were admitted under. Under an armed
	// pin a signer here has been vetted against the accept list and an unpinned
	// sender's mail never became a record at all; unarmed, the signer is whatever
	// key the envelope claimed. A client that renders "signed by X" needs to know
	// which of the two it is reading, and until this line the daemon stated it only
	// in its own log.
	stateSenderPinning(w, r)
	// THE SAME RULE FOR THE OTHER POPULATION THAT NEVER REACHED THIS BODY.
	// Refusals are payloads that were dropped BEFORE they became messages, so a
	// reader comparing the body against what their contact claims to have sent
	// needs this count beside the array, not in place of it.
	stateRefusals(w, m)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(msgs)
}

// handleGet is the FOURTH read surface over the same corruption-filtered
// slice, and it was the last one still claiming a 404 speaks for the whole
// log. Get walks MessageLog.All(), which SKIPS every line this key can
// neither open nor parse -- deliberate, because a partial write must not
// brick the mailbox. So a miss has two populations with opposite remedies:
//
//	not in the log at all   ask the sender to resend; nothing here changes it
//	on disk, unreadable     it IS here -- remedy the RIGHT KEY (wrong or
//	                        rotated) or the READER, and a trim preserves
//	                        those bytes for both
//
// MEASURED 2026-12-16 on DESKTOP-V52NF2O with a log holding ONE line sealed
// under a different key, the real handler driven over httptest:
//
//	GET /get/<id>  ->  status 404, X-Spore-Skipped-Lines ABSENT,
//	                   X-Spore-Skipped-Breakdown ABSENT
//	CorruptLogBreakdown ->  destroyed 0, unreadable 1, unparsed 0, total 1
//
// A client was told the message does not exist while its bytes sat on disk.
// The CLI `mailbox get` was taught this in 7536f2c, `mailbox list` twice
// before it, and /list in ff9e6cf; this is the same fact on the surface a
// PROGRAM reads, and it reuses the same two headers so two surfaces cannot
// describe one log two ways.
//
// THE VERDICT DOES NOT MOVE. The id is still absent from the readable log,
// so this still answers 404 with the same empty body; what changes is that
// the absence stops claiming to speak for the whole mailbox. ABSENT IS NOT
// ZERO holds here too: the headers are set ONLY when lines were skipped, so
// a clean log sends none and a client can tell "nothing was skipped" from
// "this server does not report".
func (m *Mailbox) handleGet(w http.ResponseWriter, r *http.Request, id string) {
	msg, err := m.Get(id)
	if err == store.ErrNotFound {
		// AFTER Get(), so the counts describe the read that produced this
		// miss. Read before it, they would describe the PREVIOUS read.
		// Set BEFORE http.NotFound, which writes the header itself.
		if n := m.CorruptLogLines(); n > 0 {
			w.Header().Set(skippedLinesHeader, strconv.Itoa(n))
			if d, u, p, ok := corruptBreakdownOf(m); ok {
				w.Header().Set(skippedBreakdownHeader, fmt.Sprintf(
					"destroyed=%d;unreadable=%d;unparsed=%d", d, u, p))
			}
		}
		// THE REFUSAL COUNT BELONGS ON THIS MISS MOST OF ALL. A client asks /get
		// for an id BECAUSE it believes a message should be here, and "404, and
		// three payloads were refused before they were ever messages" is the
		// answer to that question. Set BEFORE http.NotFound, which writes the
		// header itself.
		stateRefusals(w, m)
		// AND THE MODE THAT EXPLAINS A MISS FIRST. Under an armed allowlist a
		// message from a sender the operator never pinned was REFUSED before it
		// could become a record, so a client asking why its contact's mail is
		// absent gets the answer here even when nothing was "refused" under a
		// named cause. Set BEFORE http.NotFound, which writes the header itself.
		stateSenderPinning(w, r)
		http.NotFound(w, nil)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// THE SAME FACT `mailbox get` STATES, from the same helper, and for the
	// same reason: this record may be scheduled for destruction at the next
	// rotation because no age test can cover it. The verdict does not move --
	// this still answers 200 with the same body.
	stateUndatedRetentionAt(w, []Message{*msg}, m.logTTL)
	// THE SAME FACT `mailbox get` STATES, per record: whether this ONE payload
	// carries a verified signer, had one withheld, or could have none. A client
	// that polls /get only would otherwise never learn that the record it holds
	// is unattributable.
	stateAttribution(w, []Message{*msg})
	stateNativeFormat(w, []Message{*msg})
	// The same mode statement, per record. A client that only ever polls /get must
	// not have to guess whether the signer it is about to render was vetted against
	// an allowlist or merely asserted by the envelope.
	stateSenderPinning(w, r)
	// A REFUSAL IS NOT ABOUT THIS RECORD, and it is stated here anyway: /get is
	// the surface a client polls when it believes a message should exist, and
	// the refusal count is the answer to "why is my inbox shorter than what was
	// sent". Leaving it on /list alone would mean a client that only ever calls
	// /get could never learn that the mailbox dropped anything.
	stateRefusals(w, m)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(msg)
}
