package store

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// Server exposes a Store over HTTP with automatic TTL reaping. It is the
// off-chain body store both endpoints share, standing in for the DHT.
type Server struct {
	store  Store
	reaper *time.Ticker
	done   chan struct{}
}

// NewServer wraps a Store (e.g. MemStore) as an HTTP handler and starts a
// background reaper.
func NewServer(st Store, reapInterval time.Duration) *Server {
	s := &Server{store: st, reaper: time.NewTicker(reapInterval), done: make(chan struct{})}
	go func() {
		for {
			select {
			case <-s.reaper.C:
				s.store.Reap(time.Now())
			case <-s.done:
				return
			}
		}
	}()
	return s
}

// Stop halts the reaper.
func (s *Server) Stop() {
	s.reaper.Stop()
	close(s.done)
}

// Handler returns the HTTP handler for the body-store protocol.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/body/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		hexcid := strings.TrimPrefix(r.URL.Path, prefix)
		raw, err := hex.DecodeString(hexcid)
		if err != nil || len(raw) != 32 {
			http.Error(w, "bad cid", http.StatusBadRequest)
			return
		}
		var cid [32]byte
		copy(cid[:], raw)

		switch r.Method {
		case http.MethodPut:
			const maxBody = 64 << 10 // 64 KiB hard cap per body store write
			lr := io.LimitReader(r.Body, int64(maxBody)+1)
			body, err := io.ReadAll(lr)
			if err != nil {
				http.Error(w, "read", http.StatusBadRequest)
				return
			}
			// AN OVER-CAP BODY WAS REFUSED FOR THE WRONG CAUSE, AND A BODY ONE
			// BYTE OVER THE CAP WAS KEPT.
			//
			// `io.LimitReader(r.Body, maxBody+1)` silently stops at maxBody+1
			// bytes, so a longer body arrived TRUNCATED and then failed the hash
			// check below -- this handler answered "body sha256 != cid",
			// blaming the client's arithmetic for a cut the SERVER made. And
			// because the limit is maxBody+1, a body of EXACTLY maxBody+1 bytes
			// was read in full, hashed to the cid the client supplied, and was
			// STORED: the stated 64 KiB cap was really 65,537.
			//
			// MEASURED 2026-12-21 on DESKTOP-V52NF2O through this real handler
			// over a MemStore, every request carrying the HONEST cid for the
			// body it sent:
			//
			//   body bytes   status   what the store kept
			//   65536        200      65536          (correct)
			//   65537        200      65537   <- OVER THE STATED CAP
			//   65538        400 "body sha256 != cid"  <- wrong cause
			//   102400       400 "body sha256 != cid"  <- wrong cause
			//   204800       400 "body sha256 != cid"  <- wrong cause
			//
			// So an honest sender over the cap was told its hash was wrong and
			// had no way to learn the real limit, while a sender exactly one
			// byte over was accepted. Content addressing is this store's
			// integrity story and the cap is its resource story; answering one
			// question with the other question's error is the class this file
			// keeps closing.
			//
			// 413, not 400: the request is well-formed and the client chose
			// the cid and the body correctly -- it is the SIZE that cannot be
			// served, and 413 is the status that says so.
			//
			// "AT LEAST", NOT "IS": the reader stopped at maxBody+1, so a
			// longer body reached this point already truncated and the true
			// length is not knowable here. My first wording said "body is %d
			// bytes" and this package's own pin caught it -- for a 65,538-byte
			// body it reported 65,537, a fabricated exact figure. The limit is
			// the number the sender needs in order to comply, and that one IS
			// exact.
			if len(body) > maxBody {
				http.Error(w, fmt.Sprintf(
					"body exceeds this store's limit of %d bytes per body "+
						"(at least %d bytes arrived)",
					maxBody, len(body)),
					http.StatusRequestEntityTooLarge)
				return
			}
			// A BODY THAT DOES NOT HASH TO ITS OWN ADDRESS IS NOT A BODY THIS
			// STORE MAY KEEP, and this handler -- the one `spore daemon` wires onto
			// the listen address -- accepted whatever arrived.
			//
			// This is the same defect closed on the READING leg in HTTPStore.Get
			// (371e593: a store that answers 200 is not proof the body is the one
			// asked for), left open on the WRITING leg of the server that GET
			// talks to. The mailbox's own /put has verified the hash since it
			// existed (`crypto.CID(body) != cid` -> 400, internal/mailbox/http.go);
			// this handler had no such check and no import of crypto at all.
			//
			// MEASURED 2026-12-21 on DESKTOP-V52NF2O through this real handler
			// over a MemStore:
			//
			//   PUT wrong body under a fresh cid -> 200
			//   GET that cid                     -> 200, 27 bytes,
			//                                       "A COMPLETELY DIFFERENT BODY"
			//   hashes to the requested cid?     -> false
			//
			// So a body was fetchable at an address it does not own, and the
			// recipient's pointer would resolve to bytes the sender never
			// committed to. Content addressing IS this store's integrity story --
			// the off-chain body store stands in for the DHT -- so nothing
			// downstream re-derives the address and nothing else would catch it.
			//
			// 400, not 500: the client chose both the cid and the body, and it is
			// the one party that can reconcile them.
			if crypto.CID(body) != cid {
				http.Error(w, "body sha256 != cid", http.StatusBadRequest)
				return
			}
			// A RETENTION REQUEST THIS HANDLER COULD NOT READ BECAME "KEEP IT FOR
			// EVER" HERE TOO.
			//
			// The same defect was closed on the mailbox's own /put (measured
			// 2026-12-09) and this handler -- the INBOX `spore daemon` actually
			// serves (cmd/spore/main.go wires store.NewServer onto the listen
			// address) -- kept the fail-open shape: `r.Header.Get` treated an
			// absent header and an unreadable one identically, because only a
			// successful ParseInt assigned a deadline.
			//
			// MEASURED 2026-12-20 on DESKTOP-V52NF2O through this real handler
			// over a DiskStore, reading the deadline records off disk:
			//
			//   X-Burn-Deadline        PUT  .exp    reaped     GET /body
			//   absent                 200  "0"     never      200 (stated)
			//   "not-a-number"         200  "0"     never      200  THE DEFECT
			//   "12x"                  200  "0"     never      200  THE DEFECT
			//   ""                     200  "0"     never      200  THE DEFECT
			//   "-9223372036854775808" 500  none    n/a        404
			//
			// A "0" in .exp is the store's never-expires sentinel, and
			// DiskStore.Reap discovers candidates by globbing *.exp, so a sender's
			// typo returned 200 and could never be reaped again -- the compost
			// half of the at-rest bar falsified by one header on the surface that
			// exists to hold ciphertext only until a stated burn. The 500 row is
			// the other end: an unrepresentable deadline is the CLIENT's value,
			// so blaming the server for it is a misattribution even though the
			// refusal itself is correct.
			//
			// PRESENT and unreadable is now refused with its reason named; an
			// ABSENT header still means "no deadline asked for", which is the
			// documented Store contract and what every in-tree producer relies on
			// (httpstore.go, relay/client.go, relay/relay.go,
			// cmd/liveevmsend/main.go all format an integer, so no producer is
			// broken by the refusal).
			deadline := time.Time{}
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
			if err := s.store.Put(cid, body, deadline); err != nil {
				// A DEADLINE THE STORE CANNOT HOLD IS A BAD REQUEST, NOT A SERVER
				// FAULT -- the client chose the value and is the one party that can
				// fix it. The refusal itself already existed on the store; only the
				// status code misattributed it.
				if errors.Is(err, ErrDeadlineUnrepresentable) {
					http.Error(w, "X-Burn-Deadline is outside the range the retention "+
						"records can hold; omit the header to ask for no deadline, or "+
						"send a nearer unix-seconds value", http.StatusBadRequest)
					return
				}
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			body, err := s.store.Get(cid)
			// A STORE'S REFUSAL IS CLASSIFIED BY WHAT IT WRAPS, NOT BY ITS
			// IDENTITY.
			//
			// This switch compared errors by EQUALITY (`switch err { case
			// ErrExpired:`), which is only correct when the substrate returns
			// the bare sentinel. Wrapping an error to add context is the
			// ordinary Go idiom and every non-Disk substrate in this package
			// is free to do it, so the identity test silently reclassified
			// them.
			//
			// MEASURED 2026-12-06 on DESKTOP-V52NF2O, a substrate whose Get
			// returns fmt.Errorf("wraps: %w", ErrExpired):
			//
			//   GET /body/<cid>   ->  500  "wraps: store: expired"
			//   client.Get(cid)   ->  errors.Is(err, ErrExpired) = FALSE
			//
			// So an EXPIRED body was reported as a SERVER FAULT. Those want
			// opposite remedies -- a server fault says retry this store, an
			// expiry says the body is gone and the retention decision is
			// final -- and the caller was handed the wrong one. Starting the
			// switch on a bare `switch {` with errors.Is arms fixes both the
			// wrapped sentinel and the bare one with the same test.
			//
			// THE BODY-MISMATCH ARM CARRIES A CAUSE HEADER as well as the
			// status, because the client cannot infer the cause from a 500
			// body it is not supposed to parse. The bytes are REFUSED either
			// way -- T6 holds on this leg -- but "the bytes were wrong" and
			// "the server broke" are different facts and only the server
			// knows which. The header is the machine-readable half of a
			// refusal the client already receives, not a new disclosure: the
			// 500 body has always carried err.Error(), which names the same
			// cause in prose.
			switch {
			case err == nil:
				// A BODY SERVED OVER THIS BOUNDARY IS STILL A BODY SOMEONE HANDS
				// YOU, and this handler wrote whatever the substrate returned.
				//
				// MEASURED 2026-12-06 on this tree through this real handler over a
				// substrate that returns bytes which do not hash to the address
				// asked for:
				//
				//   GET /body/<cid>  ->  status=200  cause=""  body=<the lie>
				//
				// Every other leg in this package already holds the T6 line --
				// PUT above verifies the sender's bytes, the remote substrates
				// verify on their own read legs (httpstore.go, ipfsstore.go,
				// irohstore.go, multistore.go), and the relay verifies BOTH of its
				// egress legs in verifyEgressBody. The read boundary in the middle
				// of them trusted `s.store.Get` because a Get that returned bytes
				// was read as a Get that returned THE bytes.
				//
				// CHECKED HERE RATHER THAN IN EACH SUBSTRATE, because this is the
				// one place every substrate passes through, so it covers the ones
				// that do not exist yet. It also makes the classification uniform:
				// a DiskStore that notices its own corruption and a substrate that
				// notices nothing now answer the recipient identically, which is
				// the correct outcome -- the recipient's remedy does not depend on
				// which layer was honest enough to object.
				//
				// 500 WITH THE CAUSE HEADER, matching the ErrBodyMismatch arm a few
				// lines below and the PUT-side precedent: the substrate's copy is
				// wrong, which is a server fault and not the client's request. The
				// bytes are NOT written -- a refusal that hands back the body it
				// refused is not a refusal.
				if sum := crypto.CID(body); sum != cid {
					w.Header().Set(CauseHeader, CauseBodyMismatch)
					http.Error(w, fmt.Sprintf(
						"stored body does not hash to the requested cid (want %x, got %x)",
						cid[:8], sum[:8]), http.StatusInternalServerError)
					return
				}
				_, _ = w.Write(body)
			case errors.Is(err, ErrNotFound):
				http.NotFound(w, r)
			case errors.Is(err, ErrExpired):
				http.Error(w, "expired", http.StatusGone)
			case errors.Is(err, ErrBodyMismatch):
				w.Header().Set(CauseHeader, CauseBodyMismatch)
				http.Error(w, err.Error(), http.StatusInternalServerError)
			default:
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case http.MethodDelete:
			if err := s.store.Delete(cid); err != nil && err != ErrNotFound {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}
