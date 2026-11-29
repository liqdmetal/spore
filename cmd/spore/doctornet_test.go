package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/relay"
)

// fakeNow advances time on each call (clock-skew determinism).
func fakeNow() func() time.Time {
	t := time.Now()
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}

func TestCheckDNS(t *testing.T) {
	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second, lookupIP: func(ctx context.Context, host string) ([]string, error) {
		if host != "example.test" {
			return nil, fmt.Errorf("nx")
		}
		return []string{"203.0.113.1", "203.0.113.2"}, nil
	}}
	c := checkDNS(o, "example.test")
	if !c.OK {
		t.Fatalf("dns want ok, got %+v", c)
	}
	if strings.Contains(c.Note, "203.") {
		t.Fatalf("redaction leak: %q contains resolved IPs", c.Note)
	}
	if !strings.Contains(c.Note, "2 record") {
		t.Fatalf("want record count in note: %q", c.Note)
	}
}

func TestCheckDNSFailure(t *testing.T) {
	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second, lookupIP: func(ctx context.Context, host string) ([]string, error) {
		return nil, fmt.Errorf("boom")
	}}
	c := checkDNS(o, "nope")
	if c.OK {
		t.Fatal("dns must fail on resolve error")
	}
}

func TestCheckTLSAgainstTestServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second}
	c := checkTLS(o, srv.Listener.Addr().String())
	if c.OK {
		t.Fatalf("self-signed TLS must fail verification; got %+v", c)
	}
	if strings.Contains(c.Note, srv.Listener.Addr().String()) {
		t.Fatalf("redaction leak: note contains resolved addr: %q", c.Note)
	}
	_ = host
}

func TestCheckClockSkew(t *testing.T) {
	egress := "https://egress.example/ip"
	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second, EgressURL: egress}
	o.httpGet = func(ctx context.Context, url string) (*http.Response, error) {
		resp := &http.Response{Header: http.Header{}}
		resp.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
		resp.Body = http.NoBody
		return resp, nil
	}
	c := checkClockSkew(o)
	if !c.OK {
		t.Fatalf("skew want ok, got %+v (date %s)", c, o.now())
	}
	// Skew > 5s must fail.
	o.httpGet = func(ctx context.Context, url string) (*http.Response, error) {
		resp := &http.Response{Header: http.Header{}}
		resp.Header.Set("Date", time.Now().Add(-10*time.Second).UTC().Format(http.TimeFormat))
		resp.Body = http.NoBody
		return resp, nil
	}
	if c := checkClockSkew(o); c.OK {
		t.Fatalf("10s skew must fail: %+v", c)
	}
}

func TestCheckNATClassifications(t *testing.T) {
	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second, EgressURL: "https://egress.example/ip"}
	// Egress unreachable => failure note mentions classification.
	o.httpGet = func(ctx context.Context, url string) (*http.Response, error) {
		return nil, fmt.Errorf("offline")
	}
	c := checkNAT(o)
	if c.OK || !strings.Contains(c.Note, "cannot classify") {
		t.Fatalf("want cannot-classify failure: %+v", c)
	}
	// Public egress IP must never appear in the note.
	o.httpGet = func(ctx context.Context, url string) (*http.Response, error) {
		return bodyResp("203.0.113.99"), nil
	}
	c = checkNAT(o)
	if !c.OK {
		t.Fatalf("nat classify want ok: %+v", c)
	}
	if strings.Contains(c.Note, "203.0.113.99") {
		t.Fatalf("redaction leak: %q contains the public IP", c.Note)
	}
	if !strings.Contains(c.Note, "NAT") {
		t.Fatalf("want NAT classification text: %q", c.Note)
	}
}

func TestCheckStorageIntegrity(t *testing.T) {
	dir := t.TempDir()
	good := []byte("good body")
	sum := sha256.Sum256(good)
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(sum[:])), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(sum[:])+".exp"), []byte("1900000000"), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := [32]byte{1}
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(corrupt[:])), []byte("not the hashed bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(other, []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := checkStorage(dir)
	if c.OK {
		t.Fatalf("corrupt body must fail storage check: %+v", c)
	}
	if strings.Contains(c.Note, "notes.txt") || strings.Contains(c.Note, dir) {
		t.Fatalf("redaction leak: %q mentions files/paths", c.Note)
	}
	// Fix the corrupt file → ok.
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(corrupt[:])), []byte{1}, 0o600); err != nil {
		t.Fatal(err)
	}
	// {1} does not hash to 000...01 either; write actual bytes whose hash
	// matches the corrupt filename (i.e. empty pre-image check fails too).
	// Simplest: delete the bad file.
	_ = os.Remove(filepath.Join(dir, hex.EncodeToString(corrupt[:])))
	c = checkStorage(dir)
	if !c.OK {
		t.Fatalf("clean storage want ok: %+v", c)
	}
	if !strings.Contains(c.Note, "1 body") {
		t.Fatalf("want body count 1: %q", c.Note)
	}
}

func TestCheckScorecardAgainstRelay(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0xAB
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	payload, err := json.Marshal(relay.Scorecard{Schema: relay.ScorecardSchema, Pubkey: pub})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "sig": hex.EncodeToString(ed25519.Sign(key, payload))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/relay/scorecard" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	o := netProbeOpts{now: fakeNow(), Timeout: 5 * time.Second, RelayBase: srv.URL}
	c := checkScorecard(o)
	if !c.OK {
		t.Fatalf("scorecard want ok (self-attested): %+v", c)
	}
	// Pin from the signed payload itself must verify through the checker.
	signed, err := relay.VerifyScorecard(raw)
	if err != nil {
		t.Fatal(err)
	}
	o.RelayPin = signed.Pubkey
	if c := checkScorecard(o); !c.OK {
		t.Fatalf("scorecard with correct pin want ok: %+v", c)
	}
	o.RelayPin = "00"
	if c := checkScorecard(o); c.OK {
		t.Fatalf("scorecard with wrong pin must fail: %+v", c)
	}
}

func TestRunNetDoctorChecksSkipsWithoutTarget(t *testing.T) {
	checks := runNetDoctorChecks(netProbeOpts{})
	if len(checks) == 0 {
		t.Fatal("want skipped checks, got none")
	}
	for _, c := range checks {
		if !c.OK {
			t.Fatalf("skip checks must be OK (skipped, not failed): %+v", c)
		}
	}
	if checks[0].Name != "dns" {
		t.Fatalf("first check = %q, want dns", checks[0].Name)
	}
}

// bodyResp returns a 200 response with a text body.
func bodyResp(body string) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader([]byte(body))),
	}
}
