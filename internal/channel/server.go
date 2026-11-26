package channel

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

// errBodyTooLarge marks a request whose body exceeded the ceiling the box is
// willing to read. It is distinct from a malformed-JSON error because the two
// mean different things to the caller: one is hostile, the other is buggy.
var errBodyTooLarge = errors.New("channel: request body too large")

// lineBodyLimit is the largest POST /line body the box will read.
//
// A line's payload travels base64 inside JSON (4 bytes out per 3 in), so the
// ceiling is DERIVED from the same caps Post enforces rather than picked by
// hand. That is the whole point of the M3 guard: a caller whose line would have
// been refused had it been read in full is now refused before it is read at
// all. Without this the caps bounded the decoded VALUE while the box still paid
// the full transfer and decode cost of any body a client cared to send.
func (b *Box) lineBodyLimit() int64 {
	const jsonOverhead = 256
	return int64(b.cfg.MaxNameLen) + int64(b.cfg.MaxSenderLen) +
		(int64(b.cfg.MaxDataLen)/3+1)*4 + jsonOverhead
}

// presenceBodyLimit is the largest POST /presence body the box will read,
// derived the same way from MaxNameLen and MaxAddrLen.
func (b *Box) presenceBodyLimit() int64 {
	const jsonOverhead = 128
	return int64(b.cfg.MaxNameLen) + int64(b.cfg.MaxAddrLen) + jsonOverhead
}

// NewServer wraps a Box as an HTTP relay. Routes:
//
//	POST /line    {channel,sender,private,data}  -> assigns seq+ts
//	GET  /lines?channel=X&after=N               -> []Line
//	POST /presence {channel,addr}                -> heartbeat
//	GET  /online?channel=X                       -> []string
func NewServer(b *Box) http.Handler {
	return WithCORS(BoxRoutes(b))
}

// boxRoutes builds the route mux without CORS (used by WithCORS and webchat).
func BoxRoutes(b *Box) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /line", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Channel string `json:"channel"`
			Sender  string `json:"sender"`
			Private bool   `json:"private"`
			Data    []byte `json:"data"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, b.lineBodyLimit())).Decode(&req); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, errBodyTooLarge.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Channel == "" || req.Sender == "" {
			http.Error(w, "channel and sender required", http.StatusBadRequest)
			return
		}
		ln, err := b.Post(req.Channel, req.Sender, req.Private, req.Data)
		if err != nil {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		writeJSON(w, ln)
	})

	mux.HandleFunc("GET /lines", func(w http.ResponseWriter, r *http.Request) {
		ch := r.URL.Query().Get("channel")
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		writeJSON(w, b.Poll(ch, after))
	})

	mux.HandleFunc("POST /presence", func(w http.ResponseWriter, r *http.Request) {
		var p Presence
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, b.presenceBodyLimit())).Decode(&p); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, errBodyTooLarge.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if p.Addr == "" {
			http.Error(w, "addr required", http.StatusBadRequest)
			return
		}
		ch := p.Channel
		if ch == "" {
			ch = r.URL.Query().Get("channel")
		}
		if err := b.Heartbeat(ch, p.Addr); err != nil {
			// A refused heartbeat used to answer 200 OK, so the caller believed
			// it was present while no peer could see it. The status now says
			// whether the REQUEST was out of bounds (400, the caller must fix
			// what it sent) or the box was full (429, retry later) -- two
			// different facts that used to be the same word: success.
			status := http.StatusBadRequest
			if errors.Is(err, ErrRoomLimit) || errors.Is(err, ErrPresenceLimit) {
				status = http.StatusTooManyRequests
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("GET /online", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, b.Online(r.URL.Query().Get("channel")))
	})

	return mux
}

// WithCORS wraps a handler so a browser page served from any origin can call
// the JSON API (POST bodies + the GET endpoints) directly.
func WithCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
