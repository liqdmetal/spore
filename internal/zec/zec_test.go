package zec

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stubZallet answers the three methods the carrier uses, recording requests.
func stubZallet(t *testing.T, polls *int32) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var seen []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "zuser" || pass != "zpass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seen = append(seen, map[string]any{"method": req.Method, "params": req.Params})
		var result any
		var rerr any
		switch req.Method {
		case "z_sendmany":
			result = "opid-11111111-2222-3333-4444-555555555555"
		case "z_getoperationstatus":
			n := atomic.AddInt32(polls, 1)
			if n == 1 {
				result = []map[string]any{{"id": "opid-11111111-2222-3333-4444-555555555555", "status": "executing"}}
			} else {
				result = []map[string]any{{"id": "opid-11111111-2222-3333-4444-555555555555", "status": "success", "result": map[string]any{"txid": "aa11bb22"}}}
			}
		case "z_getoperationresult":
			result = []map[string]any{}
		case "z_listreceivedbyaddress":
			result = []map[string]any{{
				"txid":   "cc33dd44",
				"amount": 0.0001,
				"memo":   hex.EncodeToString(append([]byte("spore-pointer"), make([]byte, MaxMemo-13)...)),
			}}
		default:
			rerr = map[string]any{"code": -32601, "message": "Method not found"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result, "error": rerr})
	}))
	return srv, &seen
}

func TestSendMemoEncodesPointerAsHexAndPollsToTxID(t *testing.T) {
	var polls int32
	srv, seen := stubZallet(t, &polls)
	defer srv.Close()
	c := NewClient(srv.URL, "zuser", "zpass")
	ctx := context.Background()

	ptr := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	opid, err := c.SendMemo(ctx, "u1from", "u1to", "0.0001", ptr)
	if err != nil {
		t.Fatalf("SendMemo: %v", err)
	}
	if opid != "opid-11111111-2222-3333-4444-555555555555" {
		t.Fatalf("opid = %q", opid)
	}
	// Request shape: z_sendmany [from, [{address, amount(number), memo(hex)}]]
	rawReq, _ := json.Marshal((*seen)[0]["params"])
	var params []json.RawMessage
	_ = json.Unmarshal(rawReq, &params)
	if len(params) != 5 || string(params[4]) != `"FullPrivacy"` || string(params[0]) != `"u1from"` {
		t.Fatalf("z_sendmany params = %s", rawReq)
	}
	var outs []map[string]json.RawMessage
	_ = json.Unmarshal(params[1], &outs)
	if len(outs) != 1 || string(outs[0]["address"]) != `"u1to"` {
		t.Fatalf("amounts = %s", params[1])
	}
	if string(outs[0]["memo"]) != `"`+hex.EncodeToString(ptr)+`"` {
		t.Fatalf("memo = %s, want hex of the pointer", outs[0]["memo"])
	}
	if string(outs[0]["amount"]) != "0.0001" {
		t.Fatalf("amount = %s, want bare JSON number 0.0001", outs[0]["amount"])
	}

	txid, err := c.WaitSend(ctx, opid, 5*time.Second, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitSend: %v", err)
	}
	if txid != "aa11bb22" {
		t.Fatalf("txid = %q", txid)
	}
	if atomic.LoadInt32(&polls) < 2 {
		t.Fatalf("expected at least 2 status polls, got %d", polls)
	}
	if (*seen)[1]["method"] != "z_getoperationstatus" {
		t.Fatalf("second call = %v, want z_getoperationstatus", (*seen)[1]["method"])
	}
}

func TestSendMemoRejectsOversizeMemoAndBadAmount(t *testing.T) {
	c := NewClient("127.0.0.1:28232", "", "")
	ctx := context.Background()
	if _, err := c.SendMemo(ctx, "a", "b", "0.1", make([]byte, MaxMemo+1)); err == nil {
		t.Fatalf("SendMemo accepted a %d-byte memo", MaxMemo+1)
	}
	if _, err := c.SendMemo(ctx, "a", "b", "0.1", nil); err == nil {
		t.Fatalf("SendMemo accepted an empty memo")
	}
	if _, err := c.SendMemo(ctx, "a", "b", "1.123456789", []byte{1}); err == nil {
		t.Fatalf("SendMemo accepted 9 decimal places")
	}
	if _, err := c.SendMemo(ctx, "a", "b", "-1", []byte{1}); err == nil {
		t.Fatalf("SendMemo accepted a negative amount")
	}
	if _, err := c.SendMemo(ctx, "", "b", "0.1", []byte{1}); err == nil {
		t.Fatalf("SendMemo accepted an empty source address")
	}
}

func TestReceiveMemosDecodesPaddedMemo(t *testing.T) {
	var polls int32
	srv, _ := stubZallet(t, &polls)
	defer srv.Close()
	c := NewClient(srv.URL, "zuser", "zpass")
	memos, err := c.ReceiveMemos(context.Background(), "u1to")
	if err != nil {
		t.Fatalf("ReceiveMemos: %v", err)
	}
	if len(memos) != 1 || memos[0].TxID != "cc33dd44" {
		t.Fatalf("memos = %+v", memos)
	}
	raw, err := DecodeMemo(memos[0].Memo)
	if err != nil {
		t.Fatalf("DecodeMemo: %v", err)
	}
	if string(raw) != "spore-pointer" {
		t.Fatalf("decoded memo = %q, want unpadded pointer", raw)
	}
}

func TestWalletAuthFailureIsReported(t *testing.T) {
	var polls int32
	srv, _ := stubZallet(t, &polls)
	defer srv.Close()
	c := NewClient(srv.URL, "zuser", "wrong")
	if _, err := c.ReceiveMemos(context.Background(), "u1to"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong password error = %v, want a 401", err)
	}
}

func TestNormalizeEndpoint(t *testing.T) {
	if got, err := NormalizeEndpoint("127.0.0.1:28232"); err != nil || got != "http://127.0.0.1:28232" {
		t.Fatalf("bare host:port -> %q, %v", got, err)
	}
	if got, err := NormalizeEndpoint("https://wallet.example/rpc/"); err != nil || got != "https://wallet.example/rpc" {
		t.Fatalf("https URL -> %q, %v", got, err)
	}
	for _, bad := range []string{"", "ftp://x", "ws://x"} {
		if _, err := NormalizeEndpoint(bad); err == nil {
			t.Errorf("NormalizeEndpoint(%q) accepted", bad)
		}
	}
}
