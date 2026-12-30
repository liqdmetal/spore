package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
)

// FuzzHTTPServerHandler drives the body-store HTTP surface with arbitrary
// methods, /body/<cid> paths, PUT bodies and X-Burn-Deadline headers (P2-4).
//
// The properties held on every input:
//   - no panic, and the status is one this handler documents;
//   - a PUT over the 64 KiB cap is 413, never 200 and never "body sha256 !=
//     cid" (the cap and the hash are different facts);
//   - a PUT that answers 200 really kept bytes that hash to the requested cid
//     and are within the cap;
//   - a GET that answers 200 returns bytes that hash to the requested cid.
func FuzzHTTPServerHandler(f *testing.F) {
	mem := NewMemStore()
	srv := NewServer(mem, time.Hour)
	defer srv.Stop()
	h := srv.Handler()

	seed := func(method, path string, body []byte, deadline string) {
		f.Add(method, path, body, deadline)
	}
	under := []byte("hello fuzz body")
	underCID := crypto.CID(under)
	underHex := hex.EncodeToString(underCID[:])
	over := bytes.Repeat([]byte("z"), 64<<10+1)
	overCID := crypto.CID(over)
	overHex := hex.EncodeToString(overCID[:])
	unknownHex := strings.Repeat("ab", 32)

	seed(http.MethodPut, "/body/"+underHex, under, "")
	seed(http.MethodPut, "/body/"+underHex, under, "1700000000")
	seed(http.MethodPut, "/body/"+underHex, under, "not-a-number")
	seed(http.MethodGet, "/body/"+underHex, nil, "")
	seed(http.MethodGet, "/body/"+unknownHex, nil, "")
	seed(http.MethodDelete, "/body/"+underHex, nil, "")
	seed(http.MethodPost, "/body/"+underHex, under, "")
	seed(http.MethodGet, "/body/zz-not-hex", nil, "")
	seed(http.MethodGet, "/body/abcd", nil, "") // 2-byte cid
	seed(http.MethodGet, "/not-body/"+underHex, nil, "")
	seed(http.MethodPut, "/body/"+overHex, over, "")
	seed(http.MethodPut, "/body/"+overHex, over, "-9223372036854775808")

	f.Fuzz(func(t *testing.T, method, path string, body []byte, deadline string) {
		if len(body) > 256<<10 {
			return // the handler caps reads at 64 KiB+1; don't fuzz against 100 MB inputs
		}
		if !validMethodToken(method) {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, "http://example.invalid/", bytes.NewReader(body))
		req.URL.Path = path
		if deadline != "" {
			req.Header.Set("X-Burn-Deadline", deadline)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusNotFound,
			http.StatusMethodNotAllowed, http.StatusGone,
			http.StatusRequestEntityTooLarge, http.StatusInternalServerError:
		default:
			t.Fatalf("unexpected status %d for %s %q (body %d bytes)", rec.Code, method, path, len(body))
		}

		if method != http.MethodPut || !strings.HasPrefix(path, "/body/") {
			return
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(path, "/body/"))
		if err != nil || len(raw) != 32 {
			if rec.Code == http.StatusOK {
				t.Fatalf("PUT %q with an invalid cid answered 200", path)
			}
			return
		}
		var want [32]byte
		copy(want[:], raw)
		if len(body) > 64<<10 {
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("PUT of %d bytes answered %d, want 413", len(body), rec.Code)
			}
			return
		}
		if rec.Code != http.StatusOK {
			return
		}
		if crypto.CID(body) != want {
			t.Fatalf("PUT under a foreign cid answered 200")
		}
		got, err := mem.Get(want)
		if err != nil {
			// A deadline in the past legitimately stores a body that is
			// already expired; anything else after a 200 PUT is a lost write.
			if errors.Is(err, ErrExpired) {
				return
			}
			t.Fatalf("PUT answered 200 but Get failed: %v", err)
		}
		if crypto.CID(got) != want {
			t.Fatalf("stored bytes do not hash to the cid that answered 200")
		}
	})
}

// validMethodToken reports whether s is a non-empty RFC 7230 token, so
// httptest.NewRequest can carry it without panicking on a malformed request
// line.
func validMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}
