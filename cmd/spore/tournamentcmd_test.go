package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

const tournamentVector = `{"schema":"sap.tournament.refund-ready.v1","network":"testnet","genesis":"2aa5c51a13b195b7faeab3d867e9055be645eab7f3b33a11dd994f31baa86242","scid":"1111111111111111111111111111111111111111111111111111111111111111","round":"7","registration":"0","amount_atomic":"1250","open_height":"8","refund_height":"209","wallet":"deto1qyvyeyzrcm2fzf6kyq7egkes2ufgny5xn77y6typhfx9s7w3mvyd5qqynr5hx","event_id":"1638fe8a45738f6b1437258a5723e260cf244e4431e2a21adb3bc7402e920ad7"}`

func TestTournamentWatchE2Inbox(t *testing.T) {
	var card map[string]string
	if err := json.Unmarshal([]byte(tournamentVector), &card); err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	status.Store(200)
	var removed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/table/weekly/tournament-inbox" || r.Method != http.MethodGet {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(int(status.Load()))
		cards := []map[string]string{}
		if !removed.Load() {
			cards = append(cards, card)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cards": cards, "network": card["network"], "genesis": card["genesis"], "wallet": card["wallet"], "scid": card["scid"]})
	}))
	defer srv.Close()
	p := map[string]string{"source": srv.URL + "/api/table/weekly/tournament-inbox", "network": card["network"], "genesis": card["genesis"], "scid": card["scid"], "wallet": card["wallet"]}
	root := t.TempDir()
	policy := filepath.Join(root, "policy.json")
	writePolicy := func(p map[string]string) {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policy, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy(p)
	run := func(op string, extra ...string) (string, error) {
		args := append([]string{op, "-dir", root, "-policy", policy}, extra...)
		var out bytes.Buffer
		err := tournamentCmd(context.Background(), args, &out, io.Discard)
		return out.String(), err
	}
	out, err := run("watch")
	if err != nil || !strings.Contains(out, "new=true") {
		t.Fatalf("watch: %q %v", out, err)
	}
	if out, err := run("watch"); err != nil || out != "" {
		t.Fatalf("repeat watch: %q %v", out, err)
	}

	// Exercise the production send-e2 file reader, a real durable ratchet,
	// and the exact recv-e2 attachment writer. No chain transaction is broadcast.
	plaintext, err := readPlaintext(filepath.Join(root, "watch", card["event_id"]+".json"))
	if err != nil {
		t.Fatal(err)
	}
	kit := newContinuityE2Kit(t)
	ptr, raw, err := kit.sender.SendNext(kit.session, plaintext, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := ratchetwire.GetBody(kit.body, ptr, time.Now())
	if err != nil || bytes.Contains(raw, []byte(card["wallet"])) || bytes.Contains(ciphertext, []byte(card["event_id"])) {
		t.Fatalf("private pointer and ciphertext: %v", err)
	}
	frame, err := ratchetwire.FetchFrame(kit.body, ptr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	received := t.TempDir()
	g := e2Ingestor{allowUnpinned: true, ep: kit.receiver, st: kit.body, outDir: received}
	g.ingest(chain.Incoming{TxID: "fixture"}, frame, ptr, false)
	file := filepath.Join(received, "fixture.msg")
	if text, err := os.ReadFile(file); err != nil || !bytes.Equal(text, plaintext) {
		t.Fatalf("decrypted attachment: %v", err)
	}

	status.Store(503)
	if _, err := run("inbox", "-file", file); err == nil {
		t.Fatal("accepted card on outage")
	}
	if _, err := os.Stat(filepath.Join(root, "inbox")); !os.IsNotExist(err) {
		t.Fatal("marked received during outage")
	}
	status.Store(200)
	if out, err := run("inbox", "-file", file); err != nil || !strings.Contains(out, "new=true") {
		t.Fatalf("recovery: %q %v", out, err)
	}
	if out, err := run("inbox", "-file", file); err != nil || !strings.Contains(out, "new=false") {
		t.Fatalf("restarted receipt: %q %v", out, err)
	}
	removed.Store(true)
	if _, err := run("inbox", "-file", file); err == nil {
		t.Fatal("stale cached card survived fresh review")
	}
	removed.Store(false)
	wrong := maps.Clone(p)
	wrong["scid"] = strings.Repeat("22", 32)
	writePolicy(wrong)
	if _, err := run("watch"); err == nil {
		t.Fatal("wrong origin accepted")
	}
	wrong["source"] = "https://example.invalid/api/table/weekly/tournament-inbox"
	writePolicy(wrong)
	if _, err := tournamentPolicy(policy); err == nil {
		t.Fatal("external source accepted")
	}
}

func TestTournamentCardDeclinesAlterations(t *testing.T) {
	var p map[string]string
	if err := json.Unmarshal([]byte(tournamentVector), &p); err != nil {
		t.Fatal(err)
	}
	if _, err := tournamentCard([]byte(tournamentVector), p); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{
		strings.Replace(tournamentVector, `"wallet":`, `"wallet":"misleading","wallet":`, 1),
		strings.Replace(tournamentVector, `"event_id":`, `"action":"Refund","event_id":`, 1),
		strings.Replace(tournamentVector, `"round":"7"`, `"round":"07"`, 1),
		strings.Replace(tournamentVector, `"registration":"0"`, `"registration":0`, 1),
		strings.Replace(tournamentVector, `"open_height":"8"`, `"open_height":"18446744073709551615"`, 1),
		strings.Replace(tournamentVector, `"amount_atomic":"1250"`, `"amount_atomic":"1251"`, 1),
		tournamentVector + "{}",
	} {
		if _, err := tournamentCard([]byte(changed), p); err == nil {
			t.Fatal("malformed or unsigned-origin card accepted")
		}
	}
}
