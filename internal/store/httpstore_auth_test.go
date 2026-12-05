package store

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPStoreAuthorizationHeaderOnMethods(t *testing.T) {
	const token = "test-token"
	var seen []string
	// THE STUB ECHOES WHAT WAS PUT. This arm is about the Authorization header,
	// but it reaches that header THROUGH Get, and Get now refuses bytes that do
	// not hash to the address asked for -- measured 2026-12-21: this stub used to
	// answer 200 with an EMPTY body, so the arm failed on the hash (got
	// e3b0c44298fc1c14, the sha256 of nothing) before it ever looked at the
	// header, and its CID was `[32]byte{1}` regardless of the body anyway. A
	// fixture may not assert the content-addressing hole in order to observe a
	// header.
	var stored []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+":"+r.Header.Get("Authorization"))
		if r.Method == http.MethodPut {
			stored, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(stored)
		}
	}))
	defer ts.Close()

	client, err := NewHTTPStoreWithToken(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("body")
	cid := sha256.Sum256(body)
	if err := client.Put(cid, body, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(cid); err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(cid); err != nil {
		t.Fatal(err)
	}
	want := []string{"PUT:Bearer " + token, "GET:Bearer " + token, "DELETE:Bearer " + token}
	if len(seen) != len(want) {
		t.Fatalf("saw %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("request %d: got %q, want %q", i, seen[i], want[i])
		}
	}
}

func TestHTTPStoreAuthorizationHeaderAbsentByDefault(t *testing.T) {
	var authorization string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client, err := NewHTTPStore(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Delete([32]byte{}); err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		t.Fatalf("got Authorization header %q, want absent", authorization)
	}
}
