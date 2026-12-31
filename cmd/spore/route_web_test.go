package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/derosim"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// Exercise both production web handlers around the codec boundary. The
// forwarding wallet is deliberately absent from Bob's trusted contacts.
func TestRouteBrowserToDeroSim(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bin := buildSporeBinary(t)
	root := t.TempDir()
	store := "disk://" + filepath.Join(root, "store")
	ctx := context.Background()
	sim := derosim.New("aaa1", "bbb2", "ccc3")
	sim.AddWallet("relay")
	sim.AddWallet("bob")
	sim.AddWallet("alice")
	wallet := httptest.NewServer(sim.Handler())
	defer wallet.Close()
	base := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":"0x2105"}`)
	}))
	defer base.Close()
	kit := func(name, network, address string) (string, maildb.Contact) {
		dir := filepath.Join(root, name)
		check(exec.Command(bin, "init", "-dir", dir, "-chain", network).Run())
		var card struct {
			Pin string `json:"pinned_sig"`
		}
		var batch struct{ Bundles []ratchet.SPKBundle }
		for name, out := range map[string]any{"identity-card.json": &card, "batch.json": &batch} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			check(err)
			check(json.Unmarshal(b, out))
		}
		return dir, maildb.Contact{Nickname: name, Address: address, Pinned: card.Pin, Bundle: &batch.Bundles[0]}
	}
	a, alice := kit("alice", "evm", "0x"+strings.Repeat("1", 40))
	b, bob := kit("bob", "dero", sim.Address("bob"))
	relay := "0x" + strings.Repeat("2", 40)
	db, err := maildb.Open(filepath.Join(a, "mail.json"))
	check(err)
	check(db.UpsertContact(bob))
	sender, err := newWebE2(a, store, "", "")
	check(err)
	check(sender.setEVM(base.URL, evm.DefaultMailboxContract(8453), alice.Address))
	check(sender.configureBaseRoute(bob.Address + "=" + relay))
	const text = "one route, two networks"
	tx, _, err := sender.sendEVM(ctx, "bob", text)
	check(err)
	if tx.ChainID != 8453 || tx.Value != "0x0" || tx.Data[34:74] != relay[2:] {
		t.Fatal("wrong outer route")
	}
	data, err := hex.DecodeString(tx.Data[10:])
	check(err)
	size := binary.BigEndian.Uint64(data[88:96])
	if size > uint64(len(data)-96) {
		t.Fatal("truncated Base payload")
	}
	payload, ptr, err := ratchetwire.TranscodePointer(ratchetwire.JSONCodec{}, ratchetwire.DeroChainCodec{}, data[96:96+size], time.Now())
	check(err)
	argsFromWallet, err := dero.PayloadToArgs(payload)
	check(err)
	// Engram returns CH, DU, RH, WU in CBOR map order.
	argsFromWallet[0], argsFromWallet[1], argsFromWallet[2], argsFromWallet[3] =
		argsFromWallet[2], argsFromWallet[3], argsFromWallet[1], argsFromWallet[0]
	ordered, err := routeDeroPayload(dero.Entry{PayloadRPC: argsFromWallet})
	check(err)
	if !bytes.Equal(ordered, payload) {
		t.Fatal("wallet map order changed the pointer")
	}
	extra := argsFromWallet[1]
	extra.Name = "X"
	extended, err := routeDeroPayload(dero.Entry{PayloadRPC: append(argsFromWallet, extra)})
	check(err)
	if _, _, err := ratchetwire.TranscodePointer(ratchetwire.DeroChainCodec{}, ratchetwire.JSONCodec{}, extended, time.Now()); err == nil {
		t.Fatal("unexpected wallet field was discarded")
	}
	dst := dero.NewBackend(dero.NewClient(wallet.URL+"/w/relay/json_rpc", "", ""))
	check(postRoute(ctx, dst, t.TempDir(), bob.Address, payload, ptr, io.Discard))
	receiver, err := newWebE2(b, store, "", "")
	check(err)
	read := func() []webMsg {
		msgs, err := receiver.recvOnce(ctx, wallet.URL+"/w/bob/json_rpc", "")
		check(err)
		return msgs
	}
	// Replay the simulated entry from the beginning under each policy.
	if len(read()) != 0 {
		t.Fatal("unknown peer was accepted")
	}
	receiver.maildb, err = maildb.Open(filepath.Join(b, "mail.json"))
	check(err)
	alice.Blocked = true
	check(receiver.maildb.UpsertContact(alice))
	receiver.cursor = 0
	if len(read()) != 0 {
		t.Fatal("blocked peer was accepted")
	}
	alice.Blocked = false
	check(receiver.maildb.UpsertContact(alice))
	receiver.cursor = 0
	if msgs := read(); len(msgs) != 1 || msgs[0].Text != text {
		t.Fatalf("expected one decrypted message, got %d", len(msgs))
	}
	if len(read()) != 0 {
		t.Fatal("duplicate delivery")
	}

	// Use the same contacts in reverse. Only the relay spends Base gas.
	if _, err := receiver.deroDestination(alice.Address); err == nil {
		t.Fatal("unmapped peer accepted")
	}
	check(receiver.configureDeroRoute(alice.Address + "=" + sim.Address("relay")))
	replyID, _, err := receiver.send(ctx, "alice", "return via DERO", wallet.URL+"/w/bob/json_rpc", "")
	check(err)
	var requests atomic.Int32
	signed := make(chan string, 2)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		result := "0x2105"
		switch req.Method {
		case "eth_chainId":
			if r.URL.Path == "/wrong" {
				result = "0x1"
			}
		case "eth_getCode":
			result = "0x6000"
			if r.URL.Path == "/empty" {
				result = "0x"
			}
		case "eth_sendTransaction":
			requests.Add(1)
			var params []struct{ From, To, Value, Data string }
			if json.Unmarshal(req.Params, &params) != nil || len(params) != 1 {
				t.Error("invalid send")
				return
			}
			call := params[0]
			if call.From != relay || call.To != evm.DefaultMailboxContract(8453) || call.Value != "" || !strings.HasPrefix(call.Data, "0x69783d77"+strings.Repeat("0", 24)+alice.Address[2:]) {
				t.Error("wrong mailbox call")
			}
			signed <- call.Data
			result = "0x" + strings.Repeat("a", 64)
		default:
			t.Error("unexpected RPC", req.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	}))
	defer proxy.Close()
	args := []string{"-dero-inbox", sim.Address("relay"), "-dero-sender", bob.Address, "-base-from", relay, "-base-to", alice.Address, "-tx", replyID, "-wallet-rpc", wallet.URL + "/w/relay/json_rpc", "-base-rpc", proxy.URL, "-journal", t.TempDir()}
	submit := append(args, "-submit")
	refuse := func(a []string) {
		t.Helper()
		if err := routeCommand(ctx, a, io.Discard); err == nil {
			t.Fatal("unsafe route accepted")
		}
	}
	refuse(submit)
	outgoing := append(append([]string{}, args...), "-dero-outgoing")
	refuse(outgoing) // relay cannot attest to an outgoing transfer by the sender
	outgoing[11] = wallet.URL + "/w/bob/json_rpc"
	refuse(outgoing) // same six-height wait
	sim.Bump(6)
	check(routeCommand(ctx, outgoing, io.Discard))
	wrongInbox := append([]string{}, outgoing...)
	wrongInbox[1] = sim.Address("alice")
	refuse(wrongInbox)
	for i, v := range map[int]string{1: bob.Address, 3: sim.Address("relay"), 7: "0x" + strings.Repeat("0", 40), 9: "missing", 13: proxy.URL + "/wrong"} {
		bad := append([]string{}, submit...)
		bad[i] = v
		refuse(bad)
	}
	bad := append([]string{}, submit...)
	bad[13] += "/empty"
	refuse(bad)
	check(routeCommand(ctx, args, io.Discard))
	if requests.Load() != 0 {
		t.Fatal("preview or invalid route spent gas")
	}
	check(routeCommand(ctx, submit, io.Discard))
	refuse(append(outgoing, "-submit")) // same encrypted body, same journal
	refuse(submit)
	if requests.Load() != 1 {
		t.Fatal("expected one submission")
	}
	encoded, err := hex.DecodeString((<-signed)[10:])
	check(err)
	end := 96 + binary.BigEndian.Uint64(encoded[88:96])
	reverse, ok := (ratchetwire.JSONCodec{}).DecodePointer(encoded[96:end])
	if !ok {
		t.Fatal("bad Base pointer")
	}
	ep, err := ratchetwire.NewDurableEndpoint(sender.store, sender.states, time.Now())
	check(err)
	frame, err := ratchetwire.FetchFrame(sender.store, reverse.Pointer(), time.Now())
	check(err)
	if !sender.walletAllowed(ep, frame) {
		t.Fatal("reply did not match pinned DERO contact")
	}
	reply, show, err := sender.ingestFrame(ep, frame, reverse.Pointer())
	check(err)
	if !show || reply.Text != "return via DERO" {
		t.Fatal("wrong return message")
	}
}
