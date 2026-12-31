package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/peerstore"
	"github.com/liqdmetal/spore/internal/ratchet"
	"github.com/liqdmetal/spore/internal/store"
)

// Exercise the browser handlers with independent kits. Only the wallet is
// simulated. The receiver must fetch the body over the peer protocol.
func TestBrowserTestWalletPeerDelivery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell wallet fixture")
	}
	bin := buildSporeBinary(t)
	for _, name := range []string{"namada", "zano", "penumbra"} {
		t.Run(name, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			t.Setenv("WALLET_FIXTURE", root)
			wallet := filepath.Join(root, "wallet")
			check(os.WriteFile(wallet, []byte("#!/bin/sh\ncat > \"$WALLET_FIXTURE/request\"\ncat \"$WALLET_FIXTURE/reply\"\n"), 0700))
			put := func(v any) {
				b, err := json.Marshal(v)
				check(err)
				check(os.WriteFile(filepath.Join(root, "reply"), b, 0600))
			}
			read := func(path string, v any) { b, err := os.ReadFile(path); check(err); check(json.Unmarshal(b, v)) }
			initKit := func(nick, addr string) (string, maildb.Contact) {
				dir := filepath.Join(root, nick)
				check(exec.Command(bin, "init", "-dir", dir, "-chain", name).Run())
				var card struct {
					Pin string `json:"pinned_sig"`
				}
				var batch struct{ Bundles []ratchet.SPKBundle }
				read(filepath.Join(dir, "identity-card.json"), &card)
				read(filepath.Join(dir, "batch.json"), &batch)
				return dir, maildb.Contact{Nickname: nick, Address: addr, Pinned: card.Pin, Bundle: &batch.Bundles[0]}
			}
			to := "Zx" + strings.Repeat("a", 95)
			if name == "penumbra" {
				to = "penumbra1" + strings.Repeat("a", 134)
			}
			if name == "namada" {
				to = "znam1" + strings.Repeat("a", 75)
			}
			a, alice := initKit("alice", "sender")
			b, bob := initKit("bob", to)
			open := func(dir, url string, contact maildb.Contact) *webE2 {
				db, err := maildb.Open(filepath.Join(dir, "mail.json"))
				check(err)
				check(db.UpsertContact(contact))
				e, err := newWebE2(dir, url, "", "")
				check(err)
				e.testWallet, err = newTestWallet(name, wallet)
				check(err)
				return e
			}
			hold := filepath.Join(root, "hold")
			sender := open(a, "disk://"+hold, bob)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			check(err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			defer ln.Close()
			disk, err := store.NewDiskStore(hold)
			check(err)
			go peerstore.Serve(ctx, ln, disk)
			alice.Blocked = true
			receiver := open(b, "peer://"+ln.Addr().String(), alice)
			id := strings.Repeat("ab", 32)
			put(walletReply{Network: name, ID: id})
			rec := httptest.NewRecorder()
			webE2Send(rec, httptest.NewRequest(http.MethodPost, "/e2/send", strings.NewReader(`{"to":"bob","msg":"browser delivery"}`)), sender, "", "")
			var sent struct{ Txid string }
			check(json.Unmarshal(rec.Body.Bytes(), &sent))
			if sent.Txid != id {
				t.Fatal("missing send receipt")
			}
			var req walletRequest
			read(filepath.Join(root, "request"), &req)
			if req.Action != "post" || req.To != to {
				t.Fatal("wrong destination")
			}
			reply := walletReply{Network: name}
			if name == "namada" {
				memo := make([]byte, 512)
				copy(memo, req.Memo)
				reply.Notes = []walletNote{{ID: id, Height: 7, Memo: memo}}
			} else if name == "penumbra" {
				reply.Notes = []walletNote{{ID: id, Height: 7, Text: req.Comment}}
			} else {
				reply.History = json.RawMessage(`{"transfers":[{"tx_hash":"` + id + `","height":7,"comment":"` + req.Comment + `","subtransfers_by_pid":[{"subtransfers":[{"is_income":true,"amount":1}]}]}]}`)
			}
			put(reply)
			recv := func() []webMsg {
				rr := httptest.NewRecorder()
				webE2Recv(rr, httptest.NewRequest(http.MethodGet, "/e2/recv", nil), receiver, "", "")
				var rows []webMsg
				check(json.Unmarshal(rr.Body.Bytes(), &rows))
				return rows
			}
			if len(recv()) != 0 {
				t.Fatal("blocked message delivered")
			}
			alice.Blocked = false
			check(receiver.maildb.UpsertContact(alice))
			if rows := recv(); len(rows) != 1 || rows[0].Text != "browser delivery" || rows[0].Txid != id {
				t.Fatal("delivery mismatch")
			}
			if len(recv()) != 0 {
				t.Fatal("duplicate delivery")
			}
		})
	}
}
