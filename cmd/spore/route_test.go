package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"golang.org/x/crypto/sha3"
)

const routeTestDero = "dero1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqyqqhl3sy4"

func TestRouteDestination(t *testing.T) {
	e := &webE2{evmMailbox: evm.DefaultMailboxContract(8453)}
	inbox := "0x" + strings.Repeat("1", 40)
	if _, err := e.evmDestination(routeTestDero); err == nil {
		t.Fatal("unmapped DERO accepted")
	}
	if err := e.configureBaseRoute(routeTestDero + "=" + inbox); err != nil {
		t.Fatal(err)
	}
	if got, err := e.evmDestination(routeTestDero); err != nil || got != inbox {
		t.Fatal(got, err)
	}
	direct := "0x" + strings.Repeat("2", 40)
	if got, err := e.evmDestination(direct); err != nil || got != direct {
		t.Fatal(got, err)
	}
	e.evmMailbox = direct
	if err := e.configureBaseRoute(routeTestDero + "=" + inbox); err == nil {
		t.Fatal("unregistered mailbox accepted")
	}
}

func TestRouteBaseDero(t *testing.T) {
	k := newContinuityE2Kit(t)
	const text = "a private continuation"
	_, raw := k.send(t, []byte(text))
	p, err := ratchetwire.ParsePointerPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := (ratchetwire.JSONCodec{}).EncodePointer(p)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha3.NewLegacyKeccak256()
	digest.Write(payload)
	sender := "0x" + strings.Repeat("1", 40)
	inbox := "0x" + strings.Repeat("2", 40)
	tx := "0x" + strings.Repeat("3", 64)
	mailbox := evm.DefaultMailboxContract(8453)
	addrWord := func(s string) string { return strings.Repeat("0", 24) + s[2:] }
	const topic = "0x51a7f6a82d8059682354c3625e8a1c02beff14587acfc4a9ed4538d0d687d22e"
	var posts atomic.Int32
	transfers := make(chan dero.Transfer, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch req.Method {
		case "eth_chainId":
			result = "0x2105"
			if r.URL.Path == "/wrongchain" {
				result = "0x1"
			}
		case "eth_getTransactionReceipt":
			log := map[string]any{"transactionHash": tx, "address": mailbox, "blockNumber": "0x10", "topics": []string{topic, "0x" + addrWord(inbox), "0x" + addrWord(sender), fmt.Sprintf("0x%064x", 0)}, "data": fmt.Sprintf("0x%x", digest.Sum(nil))}
			if r.URL.Path == "/tampered" {
				log["data"] = tx
			}
			if r.URL.Path == "/removed" {
				log["removed"] = true
			}
			result = map[string]any{"status": "0x1", "transactionHash": tx, "from": sender, "to": mailbox, "blockNumber": "0x10", "logs": []any{log}}
		case "eth_call":
			body := payload
			if r.URL.Path == "/burned" && strings.Contains(string(req.Params), "latest") || r.URL.Path == "/unfinalized" && strings.Contains(string(req.Params), "finalized") {
				body = nil
			}
			result = fmt.Sprintf("0x%s%064x%064x%064x%x", addrWord(sender), 16, 96, len(body), body) + strings.Repeat("00", (32-len(body)%32)%32)
		case "transfer":
			posts.Add(1)
			if r.URL.Path == "/timeout" {
				http.Error(w, "unknown result", 504)
				return
			}
			var params dero.TransferParams
			if err := json.Unmarshal(req.Params, &params); err != nil || len(params.Transfers) != 1 {
				t.Error("bad DERO transfer")
				return
			}
			transfers <- params.Transfers[0]
			result = map[string]string{"txid": strings.Repeat("a", 64)}
		default:
			t.Error(req.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": result})
	}))
	defer srv.Close()
	ctx := context.Background()
	args := []string{"-base-sender", sender, "-base-inbox", inbox, "-tx", tx, "-dero-to", routeTestDero, "-base-rpc", srv.URL}
	if err := routeCommand(ctx, args, io.Discard); err != nil {
		t.Fatal(err)
	}
	submit := append(args, "-submit", "-journal", t.TempDir(), "-wallet-rpc", srv.URL)
	for _, bad := range []string{"/wrongchain", "/removed", "/burned", "/unfinalized", "/tampered"} {
		altered := append([]string{}, submit...)
		altered[9] += bad
		if err := routeCommand(ctx, altered, io.Discard); err == nil {
			t.Fatal(bad)
		}
	}
	for _, i := range []int{1, 3} {
		altered := append([]string{}, submit...)
		altered[i] = "0x" + strings.Repeat("4", 40)
		if err := routeCommand(ctx, altered, io.Discard); err == nil {
			t.Fatal("wrong route accepted")
		}
	}
	if posts.Load() != 0 {
		t.Fatal("unexpected postage")
	}
	var out bytes.Buffer
	if err := routeCommand(ctx, submit, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), strings.Repeat("a", 64)) {
		t.Fatal("no DERO receipt")
	}
	if err := routeCommand(ctx, submit, io.Discard); err == nil || posts.Load() != 1 {
		t.Fatal("duplicate spend")
	}
	transfer := <-transfers
	if transfer.Amount != 1 || transfer.Destination != routeTestDero {
		t.Fatal("wrong postage")
	}
	wire, err := dero.ArgsToPayload(transfer.PayloadRPC)
	if err != nil {
		t.Fatal(err)
	}
	received, ok := (ratchetwire.DeroChainCodec{}).DecodePointer(wire)
	if !ok || received != p || received.Pointer().Expired(time.Now()) {
		t.Fatal("pointer changed")
	}
	if m, show := webShow(t, k, received.Pointer()); !show || m.Text != text {
		t.Fatal("wrong plaintext")
	}
	submit[len(submit)-3] = t.TempDir()
	submit[len(submit)-1] = srv.URL + "/timeout"
	for i := 0; i < 2; i++ {
		if err := routeCommand(ctx, submit, io.Discard); err == nil {
			t.Fatal("timeout accepted")
		}
	}
	if posts.Load() != 2 {
		t.Fatal("ambiguous spend retried")
	}
}
