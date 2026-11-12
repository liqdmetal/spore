package relay

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/crypto"
	"github.com/liqdmetal/spore/internal/store"
)

// BenchmarkRelayPush measures the push path with a durable pending index
// (the production configuration). Each push rewrites the full index, so the
// cost grows with how many bodies are already held.
func BenchmarkRelayPush(b *testing.B) {
	st, err := store.NewDiskStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	r, err := NewDurable(st, b.TempDir()+"/index.json")
	if err != nil {
		b.Fatal(err)
	}
	r.SetAllowedDests([]string{"http://dest.invalid/mailbox"})
	// The benchmark's pushes all come from one loopback IP; lift the per-IP
	// throttle and the hold quota so the measurement covers the push path
	// at a growing queue depth, not the limits.
	r.pushLimiter = newRateLimiter(1<<30, time.Minute)
	r.SetQuotas(-1, 0, 0) // negative pending = unlimited
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	client := srv.Client()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		body := []byte(fmt.Sprintf("body-%d", i))
		cid := crypto.CID(body)
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/relay/"+fmt.Sprintf("%x", cid), bytes.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("X-Relay-Dest", "http://dest.invalid/mailbox")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			b.Fatalf("push status %d", resp.StatusCode)
		}
	}
}
