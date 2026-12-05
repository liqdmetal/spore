package store

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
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
			switch err {
			case nil:
				_, _ = w.Write(body)
			case ErrNotFound:
				http.NotFound(w, r)
			case ErrExpired:
				http.Error(w, "expired", http.StatusGone)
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
