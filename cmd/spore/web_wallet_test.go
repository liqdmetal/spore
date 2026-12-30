package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// stubDeroWalletRPC answers the DERO wallet JSON-RPC methods the browser
// wallet routes call, recording every method and the last transfer params.
type walletRPCStub struct {
	mu        sync.Mutex
	methods   []string
	transfers []map[string]any
	failOn    string
}

func (s *walletRPCStub) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string                 `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	s.mu.Lock()
	s.methods = append(s.methods, req.Method)
	fail := req.Method == s.failOn
	if req.Method == "transfer" && req.Params != nil {
		if trs, ok := req.Params["transfers"].([]interface{}); ok {
			for _, tr := range trs {
				if m, ok := tr.(map[string]interface{}); ok {
					s.transfers = append(s.transfers, m)
				}
			}
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if fail {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"0","error":{"code":-1,"message":"wallet locked"}}`))
		return
	}
	var result string
	switch req.Method {
	case "getaddress":
		result = `{"address":"dero1qyhfrd0pgtrwmnec9lzeqv38n4dj3q5zrtqrhqlaxngcucfj5vhnkqq6pn8fq"}`
	case "getbalance":
		result = `{"balance":123456,"unlocked_balance":100000}`
	case "getheight":
		result = `{"height":7504640}`
	case "transfer":
		result = `{"txid":"3f2a9c000000000000000000000000000000000000000000000000000000000001"}`
	default:
		http.Error(w, "unknown method "+req.Method, 400)
		return
	}
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"0","result":` + result + `}`))
}

func (s *walletRPCStub) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.methods...)
}

const testWalletDest = "dero1qywrzl2mc2juju4ryqassffu47pmevmns909jnrq9jurdpveyvh27qgke8uqz"

func TestWebWalletStatusReportsBalanceAndAddress(t *testing.T) {
	stub := &walletRPCStub{}
	srv := httptest.NewServer(http.HandlerFunc(stub.handler))
	defer srv.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/wallet/status", nil)
	webWalletStatus(rr, req, srv.URL+"/json_rpc", "", true)

	if rr.Code != 200 {
		t.Fatalf("status code = %d, want 200", rr.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v (body %s)", err, rr.Body.String())
	}
	if got["ok"] != true || got["chain"] != "dero" {
		t.Fatalf("ok/chain = %v/%v, want true/dero", got["ok"], got["chain"])
	}
	if got["address"] != "dero1qyhfrd0pgtrwmnec9lzeqv38n4dj3q5zrtqrhqlaxngcucfj5vhnkqq6pn8fq" {
		t.Errorf("address = %v", got["address"])
	}
	if got["balance_human"] != "1.23456" {
		t.Errorf("balance_human = %v, want 1.23456", got["balance_human"])
	}
	if got["unlocked_human"] != "1" {
		t.Errorf("unlocked_human = %v, want 1", got["unlocked_human"])
	}
	if got["height"].(float64) != 7504640 {
		t.Errorf("height = %v, want 7504640", got["height"])
	}
	if got["can_send"] != true {
		t.Errorf("can_send = %v, want true", got["can_send"])
	}
	for _, m := range stub.seen() {
		if m == "transfer" {
			t.Errorf("read-only status probe called transfer: %v", stub.seen())
		}
	}
}

func TestWebWalletStatusSurfacesRPCFailure(t *testing.T) {
	stub := &walletRPCStub{failOn: "getbalance"}
	srv := httptest.NewServer(http.HandlerFunc(stub.handler))
	defer srv.Close()

	rr := httptest.NewRecorder()
	webWalletStatus(rr, httptest.NewRequest(http.MethodGet, "/wallet/status", nil), srv.URL+"/json_rpc", "", true)
	if strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("failed wallet RPC must not report ok:true: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "wallet RPC") || !strings.Contains(rr.Body.String(), "wallet locked") {
		t.Fatalf("error body should carry the RPC message, got %s", rr.Body.String())
	}
}

func TestWebWalletSendTransfersExactAtomicAmount(t *testing.T) {
	stub := &walletRPCStub{}
	srv := httptest.NewServer(http.HandlerFunc(stub.handler))
	defer srv.Close()

	body := `{"to":"` + testWalletDest + `","amount":"1.25"}`
	rr := httptest.NewRecorder()
	webWalletSend(rr, httptest.NewRequest(http.MethodPost, "/wallet/send", strings.NewReader(body)), srv.URL+"/json_rpc", "")
	if rr.Code != 200 {
		t.Fatalf("status = %d body %s", rr.Code, rr.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["txid"] != "3f2a9c000000000000000000000000000000000000000000000000000000000001" {
		t.Errorf("txid = %q", got["txid"])
	}
	if got["amount_human"] != "1.25" {
		t.Errorf("amount_human = %q, want 1.25", got["amount_human"])
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.transfers) != 1 {
		t.Fatalf("transfer entries = %d, want 1", len(stub.transfers))
	}
	tr := stub.transfers[0]
	if tr["destination"] != testWalletDest {
		t.Errorf("destination = %v", tr["destination"])
	}
	if tr["amount"].(float64) != 125000 {
		t.Errorf("amount atomic = %v, want 125000", tr["amount"])
	}
	if _, has := tr["payload_rpc"]; has {
		t.Errorf("plain payment must not carry payload_rpc: %v", tr)
	}
}

func TestWebWalletSendRejectsBadInputBeforeRPC(t *testing.T) {
	stub := &walletRPCStub{}
	srv := httptest.NewServer(http.HandlerFunc(stub.handler))
	defer srv.Close()

	cases := []struct {
		name string
		body string
		want string
	}{
		{"bad address", `{"to":"not-an-address","amount":"1"}`, "address"},
		{"zero", `{"to":"` + testWalletDest + `","amount":"0"}`, "greater than zero"},
		{"negative", `{"to":"` + testWalletDest + `","amount":"-1"}`, "negative"},
		{"too many decimals", `{"to":"` + testWalletDest + `","amount":"1.000001"}`, "precision"},
		{"empty amount", `{"to":"` + testWalletDest + `","amount":""}`, "empty amount"},
		{"garbage", `{"to":"` + testWalletDest + `","amount":"abc"}`, "malformed"},
	}
	for _, tc := range cases {
		rr := httptest.NewRecorder()
		webWalletSend(rr, httptest.NewRequest(http.MethodPost, "/wallet/send", strings.NewReader(tc.body)), srv.URL+"/json_rpc", "")
		if !strings.Contains(rr.Body.String(), tc.want) {
			t.Errorf("%s: body = %s, want mention of %q", tc.name, rr.Body.String(), tc.want)
		}
		if rr.Code != 200 {
			t.Errorf("%s: code = %d (refusals are JSON {error}, matching /e2/send)", tc.name, rr.Code)
		}
	}
	for _, m := range stub.seen() {
		if m == "transfer" {
			t.Errorf("invalid input reached wallet transfer: %v", stub.seen())
		}
	}
}

func TestWebWalletSendBoundsRequestBody(t *testing.T) {
	stub := &walletRPCStub{}
	srv := httptest.NewServer(http.HandlerFunc(stub.handler))
	defer srv.Close()

	huge := `{"to":"` + testWalletDest + `","amount":"1","pad":"` + strings.Repeat("a", webWalletSendBodyCap+64) + `"}`
	rr := httptest.NewRecorder()
	webWalletSend(rr, httptest.NewRequest(http.MethodPost, "/wallet/send", strings.NewReader(huge)), srv.URL+"/json_rpc", "")
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413 (body %q)", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "4 KiB") {
		t.Errorf("413 body should name the cap: %q", rr.Body.String())
	}
	if len(stub.seen()) != 0 {
		t.Errorf("oversized body reached the wallet RPC: %v", stub.seen())
	}
}
