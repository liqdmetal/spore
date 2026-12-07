package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// HTTPStore is a Store backed by a remote body-store server. It is the thin
// stand-in for the DHT: a shared, content-addressed, TTL-bound store that both
// endpoints can reach so the recipient can fetch a body by CID.
//
// Protocol:
//
//	PUT    /body/{cid_hex}   body=raw ciphertext, X-Burn-Deadline: unix sec
//	GET    /body/{cid_hex}   200 body | 404 not found | 410 expired
//	DELETE /body/{cid_hex}
type HTTPStore struct {
	base   string
	token  string
	client *http.Client
}

// NewHTTPStore builds a client for a body-store server at baseURL (e.g.
// "http://host:8080"). Returns an error if baseURL is empty.
func NewHTTPStore(baseURL string) (*HTTPStore, error) {
	return NewHTTPStoreWithToken(baseURL, "")
}

// NewHTTPStoreWithToken builds a client for a body-store server, optionally
// authenticating requests with a bearer token.
func NewHTTPStoreWithToken(baseURL, bearerToken string) (*HTTPStore, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("store: empty base URL")
	}
	return &HTTPStore{
		base:   baseURL,
		token:  bearerToken,
		client: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (s *HTTPStore) authorize(req *http.Request) {
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
}

func (s *HTTPStore) path(cid [32]byte) string {
	return s.base + "/body/" + hex.EncodeToString(cid[:])
}

// Put stores body under cid with the given burn deadline.
func (s *HTTPStore) Put(cid [32]byte, body []byte, deadline time.Time) error {
	req, err := http.NewRequest(http.MethodPut, s.path(cid), bytes.NewReader(body))
	if err != nil {
		return err
	}
	s.authorize(req)
	req.Header.Set("X-Burn-Deadline", strconv.FormatInt(deadline.Unix(), 10))
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("store: put %s: %s", resp.Status, msg)
	}
	return nil
}

// Get fetches a body, translating 404/410 into ErrNotFound/ErrExpired.
func (s *HTTPStore) Get(cid [32]byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, s.path(cid), nil)
	if err != nil {
		return nil, err
	}
	s.authorize(req)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		const maxBody = 64 << 10 // 64 KiB hard cap per body store read
		lr := io.LimitReader(resp.Body, int64(maxBody)+1)
		body, err := io.ReadAll(lr)
		if err != nil {
			return nil, fmt.Errorf("store: get %s: read: %w", resp.Status, err)
		}
		// A 200 IS NOT A PROOF THAT THESE ARE THE BYTES ASKED FOR. This is the
		// ACCEPTING leg and it verified nothing: whatever arrived went to the
		// caller, which then decrypts it.
		//
		// MEASURED 2026-12-21 on DESKTOP-V52NF2O by driving this client against
		// a real store.Server over a real DiskStore:
		//
		//   client.Put(cid, good)  -> 200
		//   the .body file at that address replaced underneath
		//   client.Get(cid)        -> err=<nil>, bytes="A COMPLETELY DIFFERENT
		//                             BODY", hashes_to_requested_cid=false
		//
		// Two more the same way through the shipped handler: a body PUT under a
		// CID it does not hash to was answered 200 by the server and served back
		// under that CID, so the wrong bytes were unfetchable by their own
		// address and fetchable by a lie; and a 65,636-byte body came back as
		// 65,537 bytes with err=<nil> because of the cap above.
		//
		// T6 in ROADMAP-PRODUCTION.md is the bar: "a body is accepted only if
		// sha256(body) == the CID the pointer references. No body is served
		// because it looks like the right size or the relay said so." Every
		// other remote substrate here already holds that line on the read leg --
		// ipfsstore.go:323, irohstore.go:328 and multistore.go:219 all compare
		// the hash -- and this client, the one `spore send` uses to reach ANY
		// mailbox URL, was the exception.
		//
		// CHECKED HERE AND NOT ONLY ON THE SERVER, because in this bar the server
		// IS the untrusted party. A push-side check proves what was STORED, never
		// what is SERVED, and a corrupted file, a swapped object or a host
		// answering a different body all arrive through this call.
		if len(body) > maxBody {
			return nil, fmt.Errorf("store: get %s: %w (%d-byte body, %d-byte cap)",
				resp.Status, ErrBodyTooLarge, len(body), maxBody)
		}
		if sum := sha256.Sum256(body); sum != cid {
			return nil, fmt.Errorf("store: get %s: %w (want %x, got %x)",
				resp.Status, ErrBodyMismatch, cid[:8], sum[:8])
		}
		return body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	case http.StatusGone:
		return nil, ErrExpired
	default:
		// A 500 IS NOT AUTOMATICALLY A SERVER FAULT, and this client could not
		// tell the difference.
		//
		// The server answers 500 both for "the body I hold does not hash to the
		// address you asked for" and for "my disk is failing", and this branch
		// collapsed both into `store: get 500 Internal Server Error: 500
		// Internal Server Error` -- a message that names the status twice and
		// the cause never. The caller was told to distrust the SERVER when the
		// actionable fact was that the SUBSTRATE served corrupt bytes.
		//
		// MEASURED 2026-12-06 on DESKTOP-V52NF2O through the real Server over a
		// real DiskStore with the body file corrupted at that address:
		//
		//   resp.StatusCode              -> 500
		//   errors.Is(err, ErrBodyMismatch) -> false
		//   errors.Is(err, ErrNotFound)     -> false
		//   errors.Is(err, ErrExpired)      -> false
		//
		// The bytes were correctly REFUSED (T6 holds on this leg either way);
		// only the CLASSIFICATION was lost. Those remedies are opposite -- a
		// corrupt substrate says replace or distrust the store, a server fault
		// says retry it -- so the cause has to survive the boundary.
		//
		// The server states it in `X-Spore-Cause`, which is the machine-readable
		// half of a refusal the client already receives: nothing new is
		// disclosed, it is the same cause the 500 body has always spelled out.
		// An UNKNOWN or ABSENT cause keeps the generic error and is NEVER
		// mapped to a sentinel -- a header a caller could set by guessing would
		// let a hostile server choose the client's remedy.
		if cause := resp.Header.Get(CauseHeader); cause == CauseBodyMismatch {
			return nil, fmt.Errorf("store: get %s: %w", resp.Status, ErrBodyMismatch)
		}
		return nil, fmt.Errorf("store: get %s: %s", resp.Status, resp.Status)
	}
}

// Delete removes a body.
func (s *HTTPStore) Delete(cid [32]byte) error {
	req, err := http.NewRequest(http.MethodDelete, s.path(cid), nil)
	if err != nil {
		return err
	}
	s.authorize(req)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("store: delete %s: %s", resp.Status, resp.Status)
	}
	return nil
}

// Reap is a no-op on the client — the server reaps its own bodies.
func (s *HTTPStore) Reap(time.Time) int { return 0 }

// Len is a no-op on the client.
func (s *HTTPStore) Len() int { return 0 }
