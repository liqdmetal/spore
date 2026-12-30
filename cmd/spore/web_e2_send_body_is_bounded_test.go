package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWebE2SendBodyIsBounded: /e2/send used a bare json.Decoder on r.Body, so a
// reachable client could make the server allocate unboundedly before any
// message handling. The endpoint must refuse a body over webE2SendBodyCap
// (413) without needing a live webE2, and still answer 400 for malformed JSON.
func TestWebE2SendBodyIsBounded(t *testing.T) {
	// Oversized body: valid-looking JSON prefix followed by padding past the cap.
	big := append([]byte(`{"to":"bob","msg":"`), bytes.Repeat([]byte("a"), webE2SendBodyCap+1)...)
	big = append(big, []byte(`"}`)...)
	req := httptest.NewRequest(http.MethodPost, "/e2/send", bytes.NewReader(big))
	rec := httptest.NewRecorder()
	webE2Send(rec, req, nil, "", "")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /e2/send body: status %d, want %d; body=%q", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "1 MiB") {
		t.Errorf("oversized refusal does not name the cap: %q", rec.Body.String())
	}

	// Bad JSON still gets the ordinary 400.
	req = httptest.NewRequest(http.MethodPost, "/e2/send", strings.NewReader("{not json"))
	rec = httptest.NewRecorder()
	webE2Send(rec, req, nil, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed /e2/send body: status %d, want %d; body=%q", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
