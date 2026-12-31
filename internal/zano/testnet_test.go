package zano

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func TestNativePayment(t *testing.T) {
	alice, bob := "Zx"+strings.Repeat("a", 95), "Zx"+strings.Repeat("b", 95)
	key := []byte(strings.Repeat("x", 64))
	for _, mode := range []string{"ok", "mainnet", "lag", "wrong wallet", "unfunded", "disabled", "wrong recipient", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			var sent int
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/getinfo" || r.Header.Get("Zano-Access-Token") != "" {
					t.Error("bad node request")
				}
				version := "2.2.3.614[testnet-843194b]"
				tip := 5
				if mode == "mainnet" {
					version = "2.2.3.614"
				}
				if mode == "lag" {
					tip++
				}
				json.NewEncoder(w).Encode(map[string]any{"status": "OK", "version": version, "height": 5, "max_net_seen_height": tip, "synchronized_connections_count": 1})
			}))
			defer node.Close()
			p := (ratchetwire.PointerPayload{Version: 2, BurnDeadline: uint64(time.Now().Unix() + 600)}).MarshalBinary()
			want, _ := EncodeComment(p)
			wallet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q struct {
					Method string
					Params struct {
						Destinations []struct {
							Address string
							Amount  uint64
						}
						Fee, Mixin uint64
						Comment    string
					}
				}
				if r.Header.Get("Zano-Access-Token") == "" || json.NewDecoder(r.Body).Decode(&q) != nil {
					t.Error("bad wallet request")
					return
				}
				v := map[string]any{}
				switch q.Method {
				case "getaddress":
					v["address"] = alice
					if mode == "wrong wallet" {
						v["address"] = bob
					}
				case "getbalance":
					if mode != "unfunded" {
						v["unlocked_balance"] = 110000000000
					}
				case "transfer":
					sent++
					d := q.Params.Destinations
					if len(d) != 1 || d[0].Address != bob || d[0].Amount != 100000000000 || q.Params.Fee != 10000000000 || q.Params.Mixin != 10 || q.Params.Comment != want {
						t.Error("unexpected transfer")
					}
					if mode != "unknown" {
						v["tx_hash"] = strings.Repeat("ab", 32)
					}
				default:
					t.Error("unexpected method")
				}
				json.NewEncoder(w).Encode(map[string]any{"id": "spore", "result": v})
			}))
			defer wallet.Close()
			to := bob
			if mode == "disabled" {
				to = ""
			}
			client, err := NewTestnet(strings.TrimPrefix(wallet.URL, "http://"), strings.TrimPrefix(node.URL, "http://"), alice, to, key)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "wrong recipient" {
				to = alice
			}
			res, err := client.Post(context.Background(), to, p)
			if (mode == "ok") != (err == nil) || (err == nil && res.TxID == "") {
				t.Fatalf("unexpected receipt %v", err)
			}
			count := 0
			if mode == "ok" || mode == "unknown" {
				count = 1
			}
			if sent != count {
				t.Fatal("unexpected transfer count", sent)
			}
		})
	}
}
func TestLocatorExpiresBeforeFetch(t *testing.T) {
	p := ratchetwire.PointerPayload{Version: 2, BurnDeadline: 123}
	if _, err := ratchetwire.GetBody(nil, p.Pointer(), time.Unix(123, 0)); !errors.Is(err, ratchetwire.ErrExpired) {
		t.Fatal(err)
	}
}
