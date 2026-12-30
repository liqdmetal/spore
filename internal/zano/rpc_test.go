package zano

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func TestHistoryRPC(t *testing.T) {
	key := []byte("test-only")
	var mu sync.Mutex
	seen := map[string]bool{}
	comment, err := EncodeComment((ratchetwire.PointerPayload{Version: 1, BurnDeadline: 1}).MarshalBinary())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string
			Params struct {
				Order         string
				Offset, Count int
				Confirmed     bool `json:"exclude_unconfirmed"`
			}
		}
		if r.Method != "POST" || r.URL.Path != "/json_rpc" || json.Unmarshal(body, &req) != nil || req.Method != "get_recent_txs_and_info3" || req.Params.Order != "FROM_BEGIN_TO_END" || req.Params.Count != 50 || !req.Params.Confirmed {
			t.Error("unexpected request")
			return
		}
		parts := strings.Split(r.Header.Get("Zano-Access-Token"), ".")
		if len(parts) != 3 {
			t.Error("missing JWT")
			return
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(parts[0] + "." + parts[1]))
		sig, _ := base64.RawStdEncoding.DecodeString(parts[2])
		payload, _ := base64.RawStdEncoding.DecodeString(parts[1])
		var claims struct {
			Exp  int64
			Salt string
			Hash string `json:"body_hash"`
		}
		digest := sha256.Sum256(body)
		if !hmac.Equal(sig, mac.Sum(nil)) || json.Unmarshal(payload, &claims) != nil || claims.Hash != hex.EncodeToString(digest[:]) || claims.Exp <= time.Now().Unix() || len(claims.Salt) != 64 || seen[claims.Salt] {
			t.Error("bad JWT")
			return
		}
		seen[claims.Salt] = true
		rows := make([]any, 50)
		if req.Params.Offset == 50 {
			rows = []any{map[string]any{"tx_hash": strings.Repeat("ab", 32), "height": 23, "comment": comment, "subtransfers_by_pid": []any{map[string]any{"subtransfers": []any{map[string]any{"amount": 1, "is_income": true}}}}}}
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "spore", "result": map[string]any{"total_transfers": 51, "last_item_index": req.Params.Offset + len(rows) - 1, "transfers": rows}})
	}))
	defer srv.Close()
	wallet, err := NewWallet(srv.Listener.Addr().String(), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := wallet.ListIncoming(context.Background(), 23)
	if err != nil || len(got) != 1 || got[0].ScanHeight != 23 {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestEmptyWalletOmitsTransfers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":"spore","result":{"last_item_index":0,"pi":{},"total_transfers":0}}`)
	}))
	defer srv.Close()
	wallet, err := NewWallet(srv.Listener.Addr().String(), []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := wallet.ListIncoming(context.Background(), 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("empty wallet returned %d rows, %v", len(rows), err)
	}
}

func TestHistoryFailsClosed(t *testing.T) {
	for _, a := range []string{"example.org:80", "192.0.2.1:80", "127.0.0.1:0"} {
		if _, err := NewWallet(a, []byte("test")); err == nil {
			t.Fatal("accepted", a)
		}
	}
	if _, err := NewWallet("127.0.0.1:80", nil); err == nil {
		t.Fatal("empty secret")
	}
	for _, body := range []string{
		`{"id":"other","result":{"transfers":[],"total_transfers":0}}`,
		`{"id":"spore","result":{"transfers":[],"total_transfers":1}}`,
		`{"id":"spore","result":{"transfers":[{}],"total_transfers":1,"last_item_index":12}}`,
		`{"id":"spore","error":{"code":-1,"message":"private"}}`,
		`{"id":"spore","result":{"total_transfers":1,"last_item_index":0}}`,
		`{"id":"spore","result":{"total_transfers":0,"last_item_index":1}}`,
		`{"id":"spore","result":{"total_transfers":0,"last_item_index":0,"transfers":null}}`,
		"redirect",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/json_rpc" {
				t.Error("followed redirect")
				return
			}
			if body == "redirect" {
				http.Redirect(w, r, "/other", 307)
				return
			}
			io.WriteString(w, body)
		}))
		wallet, err := NewWallet(srv.Listener.Addr().String(), []byte("test"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = wallet.ListIncoming(context.Background(), 0)
		srv.Close()
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("unsafe response", err)
		}
	}
}
