package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/store"
)

// TestADeadlineTheStoreRefusesIsTheSendersBadRequest: a retention value the
// substrate cannot represent is the SENDER's error, and the relay answered it
// as its own fault.
//
// MEASURED 2026-12-22 through the real Handler() over a fresh DiskStore, with
// X-Relay-Dest pointing at an allowlisted mailbox:
//
//	X-Burn-Deadline       status  body
//	-9223372036854775808  500     "store: deadline out of representable range"
//	 9223372036854775807  500     "store: deadline out of representable range"
//	-1                    202     (honoured)
//	 0                    202     (honoured)
//
// Two defects in the 500 rows, and they are separate.
//
// The STATUS blamed the relay: 5xx invites the pusher to retry the identical
// request, and that request can never succeed, so the retry loop is the
// opposite of the remedy. Every OTHER client-chosen malformation at this same
// handler already gets 400 -- an empty header, a non-integer header, a cid
// mismatch, an over-large body -- so this was the one row where "I could not
// read your request" was answered as "I am broken".
//
// The BODY echoed the store's internal error text over the wire. The pusher
// cannot act on a substrate detail, and it names which backend the relay runs.
// The mailbox's push handler states the remedy in the operator's terms; the
// relay is the OTHER surface that terminates a sender's deadline header, so an
// operator reading either one gets the same answer.
//
// WHY THE STORE IS A DISKSTORE HERE: MemStore accepts any time.Time, so this
// refusal is unreachable through it. Asserting against MemStore would pin
// nothing.
func TestADeadlineTheStoreRefusesIsTheSendersBadRequest(t *testing.T) {
	for _, hdr := range []string{"-9223372036854775808", "9223372036854775807"} {
		hdr := hdr
		t.Run(hdr, func(t *testing.T) {
			st, err := store.NewDiskStore(t.TempDir())
			if err != nil {
				t.Fatalf("diskstore: %v", err)
			}
			r := New(st)
			r.SetAllowedDests([]string{"http://127.0.0.1:1"})
			srv := httptest.NewServer(r.Handler())
			t.Cleanup(srv.Close)

			body := "deadline-the-store-cannot-hold"
			sum := sha256.Sum256([]byte(body))
			url := fmt.Sprintf("%s/relay/%s", srv.URL, hex.EncodeToString(sum[:]))
			req, err := http.NewRequest(http.MethodPut, url, strings.NewReader(body))
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			req.Header.Set("X-Relay-Dest", "http://127.0.0.1:1")
			req.Header.Set("X-Burn-Deadline", hdr)

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("push: %v", err)
			}
			defer resp.Body.Close()
			got, _ := io.ReadAll(resp.Body)
			text := string(got)

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: a value the SENDER chose must not "+
					"be reported as the relay's fault (body %q)", resp.StatusCode, text)
			}
			// The substrate's own words must not cross the wire: they name the
			// backend and give the pusher nothing to act on.
			if strings.Contains(text, "store:") {
				t.Fatalf("body leaks the store's internal error: %q", text)
			}
			// The remedy has to be IN the message, or the sender is told "no"
			// with no way to comply.
			for _, want := range []string{"X-Burn-Deadline", "omit the header"} {
				if !strings.Contains(text, want) {
					t.Fatalf("body %q does not name the remedy (%q)", text, want)
				}
			}
			// And nothing may be held: a refused retention decision must not
			// become a held ciphertext with a different lifetime.
			if n := len(r.pending); n != 0 {
				t.Fatalf("relay holds %d pending body/bodies after refusing the "+
					"deadline; a refused request must hold nothing", n)
			}
		})
	}
}
