package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/zano"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLabWalletRoutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell wallet fixture")
	}
	for _, name := range []string{"zano", "namada", "penumbra"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "wallet")
			t.Setenv("WALLET_FIXTURE", dir)
			if err := os.WriteFile(path, []byte("#!/bin/sh\ncat > \"$WALLET_FIXTURE/input\"\ncat \"$WALLET_FIXTURE/output\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
			fs.String("chain", name, "")
			fs.String("test-wallet", path, "")
			auto := fs.Bool("auto-ack", true, "")
			allow := fs.Bool("allow-unpinned-e2", false, "")
			if _, err := e2Carrier(fs); err == nil {
				t.Fatal("paid replies allowed")
			}
			*auto = false
			*allow = true
			if _, err := e2Carrier(fs); err == nil {
				t.Fatal("unpinned receive allowed")
			}
			*allow = false
			carrier, err := e2Carrier(fs)
			if err != nil {
				t.Fatal(err)
			}
			wallet := carrier.Chain.(*testWallet)
			if (&webE2{testWallet: wallet}).chainName() != name {
				t.Fatal("web route")
			}
			id := strings.Repeat("ab", 32)
			reply := func(v any) {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, "output"), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			for _, v := range []byte{1, 2} {
				p := ratchetwire.PointerPayload{Version: v, BurnDeadline: 9999999999}
				if v == 2 {
					p.IrohHash[0] = 1
				}
				raw := p.MarshalBinary()
				to := "Zx" + strings.Repeat("a", 95)
				if name == "penumbra" {
					to = "penumbra1" + strings.Repeat("a", 134)
				}
				if name == "namada" {
					to = "znam1" + strings.Repeat("a", 75)
				}
				reply(walletReply{Network: name, ID: id})
				if _, err := wallet.PostPayload(ctx, to, raw, 1); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(filepath.Join(dir, "input"))
				if err != nil {
					t.Fatal(err)
				}
				var req walletRequest
				if json.Unmarshal(b, &req) != nil || req.Network != name || req.Action != "post" || req.To != to {
					t.Fatal("bad request")
				}
				r := walletReply{Network: name}
				if name == "namada" {
					memo, _ := ratchetwire.EncodeNoteMemo(raw)
					if !bytes.Equal(req.Memo, memo) || req.Comment != "" {
						t.Fatal("wrong memo")
					}
					padded := make([]byte, 512)
					copy(padded, memo)
					note := walletNote{ID: id, Height: 8, Memo: padded}
					r.Notes = []walletNote{note, note}
				} else if name == "penumbra" {
					if req.Comment == "" || len(req.Memo) > 0 {
						t.Fatal("missing text memo")
					}
					r.Notes = []walletNote{{ID: id, Height: 8, Text: req.Comment}, {ID: id, Height: 8, Text: req.Comment + "="}}
				} else {
					comment, _ := zano.EncodeComment(raw)
					if req.Comment != comment || len(req.Memo) > 0 {
						t.Fatal("wrong comment")
					}
					r.History = json.RawMessage(`{"transfers":[{"height":8,"tx_hash":"` + id + `","comment":"` + comment + `","subtransfers_by_pid":[{"subtransfers":[{"is_income":true,"amount":1}]}]}]}`)
				}
				reply(r)
				rows, err := wallet.ListIncoming(ctx, 8)
				if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Payload, raw) {
					t.Fatal("bad receive", err)
				}
				rows, err = wallet.ListIncoming(ctx, 9)
				if err != nil || len(rows) != 0 {
					t.Fatal("stale delivery")
				}
				reply(walletReply{Network: "other", ID: id})
				if _, err := wallet.ListIncoming(ctx, 0); err == nil {
					t.Fatal("network mismatch accepted")
				}
			}
		})
	}
}
