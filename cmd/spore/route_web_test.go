package main

import (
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
}
