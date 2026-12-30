package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func TestZecE2Carrier(t *testing.T) {
	addr := "utest1" + strings.Repeat("a", 60)
	fs, _ := newRecvE2Flagset()
	memo := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch req.Method {
		case "z_sendmany":
			var outputs []struct {
				Memo   string
				Amount json.Number
			}
			if err := json.Unmarshal(req.Params[1], &outputs); err != nil || len(outputs) != 1 || outputs[0].Amount.String() != "0.00000001" {
				t.Error("bad postage")
				return
			}
			memo <- outputs[0].Memo
			result = "op"
		case "z_getoperationstatus":
			result = []any{map[string]any{"id": "op", "status": "success", "result": map[string]string{"txid": "sent"}}}
		case "z_getoperationresult":
			result = []any{}
		case "z_listtransactions":
			if string(req.Params[0]) != `"mine"` || string(req.Params[1]) != "20" {
				t.Error("bad account or cursor")
			}
			m := <-memo
			m += strings.Repeat("0", 1024-len(m))
			output := func(pool, to string, change bool, s string) any {
				return map[string]any{"pool": pool, "to_account": to, "is_change": change, "memo": s}
			}
			tx := func(height int) any {
				return map[string]any{"txid": "sent", "account_uuid": "mine", "mined_height": height, "outputs": []any{output("ironwood", "other", false, m), output("ironwood", "mine", true, m), output("ironwood", "mine", false, "hello"), output("ironwood", "mine", false, m[:1022]+"01"), output("transparent", "mine", false, m), output("orchard", "mine", false, m), output("ironwood", "mine", false, m)}}
			}
			result = []any{tx(0), tx(19), tx(20)}
		default:
			t.Errorf("unexpected RPC %s", req.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	defer server.Close()
	if err := fs.Parse([]string{"-chain", "zec", "-rpc", server.URL, "-from", addr, "-zec-account", "mine"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e2Carrier(fs); err == nil {
		t.Fatal("missing opt-in accepted")
	}
	fs.Set("zec-unverified", "true")
	c, err := e2Carrier(fs)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"allow-unpinned-e2", "auto-ack"} {
		fs.Set(flag, "true")
		if _, err := e2Carrier(fs); err == nil {
			t.Fatal("accepted", flag)
		}
		fs.Set(flag, "false")
	}
	ctx := context.Background()
	for _, version := range []byte{ratchetwire.PointerV1, ratchetwire.PointerV2} {
		raw := (ratchetwire.PointerPayload{Version: version, BurnDeadline: 123456}).MarshalBinary()
		if _, err := c.PostPointer(ctx, "u1"+strings.Repeat("a", 60), raw, 1); err == nil {
			t.Fatal("mainnet address accepted")
		}
		if _, err := c.PostPointer(ctx, "t1transparent", raw, 1); err == nil {
			t.Fatal("transparent transfer accepted")
		}
		if post, err := c.PostPointer(ctx, addr, raw, 1); err != nil || post.TxID != "sent" {
			t.Fatalf("send %v %v", post, err)
		}
		got, err := c.Chain.ListIncoming(ctx, 20)
		if err != nil || len(got) != 2 || !bytes.Equal(got[1].Payload, raw) || got[0].Sender != "" || got[0].ScanHeight != 20 || !bytes.Equal(got[0].Payload, raw) {
			t.Fatalf("history %v %v", got, err)
		}
	}
}
