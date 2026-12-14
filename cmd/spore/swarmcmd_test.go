package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/peerstore"
	"github.com/liqdmetal/spore/internal/store"
	"github.com/liqdmetal/spore/internal/swarm"
)

func swarmPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/1000)
	}
	return b
}

func writeTemp(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// serveHold runs the same listener `spore serve` runs, on loopback, over dir.
func serveHold(t *testing.T, dir string) string {
	t.Helper()
	st, err := peerstore.NewSporePeerStore(peerstore.SporePeerConfig{Dir: dir, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st.LocalAddr()
}

// The whole user path over a real socket: the sender shares into the hold its
// `spore serve` serves, the ticket goes into a file, and the recipient fetches
// through sporepeer:// into a directory under the suggested name.
func TestShareThenFetchOverASporePeerSocket(t *testing.T) {
	tmp := t.TempDir()
	hold := filepath.Join(tmp, "sender-hold")
	data := swarmPattern(9<<20 + 333) // three 4 MiB pieces
	src := writeTemp(t, tmp, "quarterly report.pdf", data)
	ticketPath := filepath.Join(tmp, "ticket")

	var out bytes.Buffer
	if err := runShare([]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", ticketPath, "-ttl", "1h"}, &out, time.Now); err != nil {
		t.Fatalf("share: %v", err)
	}
	if !strings.Contains(out.String(), "as 3 piece(s) of 4194304 bytes") {
		t.Fatalf("share output: %s", out.String())
	}
	raw, err := os.ReadFile(ticketPath)
	if err != nil {
		t.Fatal(err)
	}
	ticket := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(ticket, "spore-swarm-1:") {
		t.Fatalf("ticket file holds %q", ticket)
	}
	if strings.Contains(out.String(), ticket[len("spore-swarm-1:")+64:]) {
		t.Fatal("share printed the file key")
	}
	if fi, err := os.Stat(ticketPath); err != nil || (os.PathSeparator == '/' && fi.Mode().Perm() != 0o600) {
		t.Fatalf("ticket file mode: %v %v", fi.Mode(), err)
	}

	addr := serveHold(t, hold)
	recvHold := filepath.Join(tmp, "recv-hold")
	outDir := filepath.Join(tmp, "downloads")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runFetch([]string{"-store", "sporepeer://" + addr, "-store-dir", recvHold, "-ticket-file", ticketPath, "-out-dir", outDir}, nil, &out)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "quarterly report.pdf"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("fetched file differs (%v)", err)
	}
}

// A recipient that fetched with -cache-dir pointed at its own serve hold can
// serve the next recipient with the original sender gone.
func TestARecipientsCacheServesTheNextRecipient(t *testing.T) {
	tmp := t.TempDir()
	senderHold := filepath.Join(tmp, "a")
	data := swarmPattern(5<<20 + 1)
	src := writeTemp(t, tmp, "f.bin", data)
	ticketPath := filepath.Join(tmp, "ticket")
	if err := runShare([]string{"-store", "disk://" + senderHold, "-file", src, "-ticket-out", ticketPath}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}

	senderPeer, err := peerstore.NewSporePeerStore(peerstore.SporePeerConfig{Dir: senderHold, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	bHold := filepath.Join(tmp, "b")
	if err := runFetch([]string{"-store", "sporepeer://" + senderPeer.LocalAddr(), "-store-dir", filepath.Join(tmp, "b-unused"),
		"-ticket-file", ticketPath, "-cache-dir", bHold, "-out", filepath.Join(tmp, "b.out")}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	senderPeer.Close() // the sender goes offline

	bAddr := serveHold(t, bHold)
	cOut := filepath.Join(tmp, "c.out")
	if err := runFetch([]string{"-store", "sporepeer://" + bAddr, "-store-dir", filepath.Join(tmp, "c-hold"),
		"-ticket-file", ticketPath, "-out", cOut}, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("third party fetching from the first recipient: %v", err)
	}
	got, _ := os.ReadFile(cOut)
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatal("third party's copy differs")
	}
}

func TestFetchInfoReadsOnlyTheManifest(t *testing.T) {
	tmp := t.TempDir()
	hold := filepath.Join(tmp, "hold")
	src := writeTemp(t, tmp, "notes.txt", swarmPattern(3000))
	tp := filepath.Join(tmp, "t")
	if err := runShare([]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", tp, "-piece-size", "1024"}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runFetch([]string{"-store", "disk://" + hold, "-ticket-file", "-", "-info"}, mustOpen(t, tp), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "length 3000 bytes in 3 piece(s)") || !strings.Contains(out.String(), `"notes.txt"`) {
		t.Fatalf("info output: %s", out.String())
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 3 {
		t.Fatalf("-info wrote something: %d entries", len(entries))
	}
}

func mustOpen(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestShareRefusesWhatItCannotDeliver(t *testing.T) {
	tmp := t.TempDir()
	src := writeTemp(t, tmp, "f", swarmPattern(100))
	existing := writeTemp(t, tmp, "existing-ticket", []byte("x"))
	hold := filepath.Join(tmp, "hold")
	for name, tc := range map[string]struct {
		args  []string
		usage bool
	}{
		"no ticket file":          {[]string{"-store", "disk://" + hold, "-file", src}, true},
		"no file":                 {[]string{"-store", "disk://" + hold, "-ticket-out", filepath.Join(tmp, "t1")}, true},
		"zero ttl":                {[]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", filepath.Join(tmp, "t2"), "-ttl", "0"}, true},
		"peer:// cannot be put":   {[]string{"-store", "peer://127.0.0.1:1", "-file", src, "-ticket-out", filepath.Join(tmp, "t3")}, true},
		"name with a separator":   {[]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", filepath.Join(tmp, "t4"), "-name", "../x"}, true},
		"name and no-name":        {[]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", filepath.Join(tmp, "t5"), "-name", "a", "-no-name"}, true},
		"piece over the http cap": {[]string{"-store", "https://mailbox.invalid/u/x", "-file", src, "-ticket-out", filepath.Join(tmp, "t6"), "-piece-size", "65536"}, false},
		"existing ticket file":    {[]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", existing}, false},
		"stray argument":          {[]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", filepath.Join(tmp, "t7"), "extra"}, true},
	} {
		err := runShare(tc.args, &bytes.Buffer{}, time.Now)
		var u usageError
		if err == nil || errors.As(err, &u) != tc.usage {
			t.Errorf("%s: got %v (usage error: %v), want a refusal with usage=%v", name, err, errors.As(err, &u), tc.usage)
		}
	}
	if b, _ := os.ReadFile(existing); string(b) != "x" {
		t.Fatal("an existing ticket file was overwritten")
	}
	// Nothing was stored by any refused share, and no ticket file was left.
	if st, err := store.NewDiskStore(hold); err == nil && st.Len() != 0 {
		t.Fatalf("%d bodies stored by refused shares", st.Len())
	}
	for i := 1; i <= 7; i++ {
		if _, err := os.Stat(filepath.Join(tmp, "t"+string(rune('0'+i)))); err == nil {
			t.Fatalf("refused share %d left a ticket file", i)
		}
	}
}

// Through the HTTP mailbox a body is at most 64 KiB, so the default piece and
// the largest file both shrink, and a file over that is refused up front.
func TestShareSizesPiecesToTheCarrier(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want uint32
	}{
		{"disk:///x", 4 << 20}, {"sporepeer://h:1", 4 << 20}, {"iroh://x", 4 << 20},
		{"nostr://r", 255 << 10}, {"https://m/u/x", 63 << 10}, {"http://m/u/x", 63 << 10},
	} {
		limit, err := storeBodyLimit(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		ps := defaultPieceSize(limit)
		if ps != tc.want || !swarm.ValidPieceSize(ps) || int(ps)+16 > limit {
			t.Errorf("%s: default piece %d, want %d under a %d-byte limit", tc.url, ps, tc.want, limit)
		}
		if swarm.MaxFileFor(limit, ps, 0) == 0 {
			t.Errorf("%s: no file fits at the default piece size", tc.url)
		}
	}

	tmp := t.TempDir()
	limit, _ := storeBodyLimit("https://m")
	over := int(swarm.MaxFileFor(limit, defaultPieceSize(limit), 1)) + 1
	src := writeTemp(t, tmp, "f", make([]byte, over))
	err := runShare([]string{"-store", "https://mailbox.invalid/u/x", "-file", src, "-ticket-out", filepath.Join(tmp, "t")}, &bytes.Buffer{}, time.Now)
	if err == nil || !strings.Contains(err.Error(), "a share holds at most") {
		t.Fatalf("got %v, want the size refusal before any network use", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "t")); err == nil {
		t.Fatal("a refused share left a ticket file")
	}
}

func TestFetchRefusesBadInputAndNeverOverwrites(t *testing.T) {
	tmp := t.TempDir()
	hold := filepath.Join(tmp, "hold")
	data := swarmPattern(4000)
	src := writeTemp(t, tmp, "f", data)
	tp := filepath.Join(tmp, "t")
	if err := runShare([]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", tp, "-piece-size", "1024"}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}
	ticket, _ := os.ReadFile(tp)
	padded := writeTemp(t, tmp, "padded", append(append([]byte("  \r\n"), ticket...), "\r\n\n"...))
	junk := writeTemp(t, tmp, "junk", append([]byte("here is the ticket: "), ticket...))
	huge := writeTemp(t, tmp, "huge", bytes.Repeat([]byte(" "), maxTicketFile+1))
	existing := writeTemp(t, tmp, "existing", []byte("keep me"))

	ok := filepath.Join(tmp, "ok.out")
	if err := runFetch([]string{"-store", "disk://" + hold, "-ticket-file", padded, "-out", ok}, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("whitespace around the ticket: %v", err)
	}
	if got, _ := os.ReadFile(ok); !bytes.Equal(got, data) {
		t.Fatal("fetched bytes differ")
	}
	for name, args := range map[string][]string{
		"ticket with text around it": {"-store", "disk://" + hold, "-ticket-file", junk, "-out", filepath.Join(tmp, "a")},
		"oversized ticket file":      {"-store", "disk://" + hold, "-ticket-file", huge, "-out", filepath.Join(tmp, "b")},
		"existing output":            {"-store", "disk://" + hold, "-ticket-file", tp, "-out", existing},
		"over -max-size":             {"-store", "disk://" + hold, "-ticket-file", tp, "-out", filepath.Join(tmp, "c"), "-max-size", "3999"},
		"two output modes":           {"-store", "disk://" + hold, "-ticket-file", tp, "-out", filepath.Join(tmp, "d"), "-info"},
		"no output mode":             {"-store", "disk://" + hold, "-ticket-file", tp},
		"no ticket":                  {"-store", "disk://" + hold, "-out", filepath.Join(tmp, "e")},
	} {
		if err := runFetch(args, nil, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep me" {
		t.Fatal("an existing output file was overwritten")
	}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		if _, err := os.Stat(filepath.Join(tmp, n)); err == nil {
			t.Fatalf("refused fetch left %s behind", n)
		}
	}
}

func TestOutDirNeverUsesADeviceNameOrNoName(t *testing.T) {
	for _, n := range []string{"CON", "nul.txt", "Com1", "LPT9.log", "aux ", "conin$"} {
		if !reservedDeviceName(n) {
			t.Errorf("%q not recognised as a device name", n)
		}
	}
	for _, n := range []string{"console", "nul-report.txt", "COM", "com10", "lpt", "a.con"} {
		if reservedDeviceName(n) {
			t.Errorf("%q wrongly treated as a device name", n)
		}
	}
	tmp := t.TempDir()
	hold := filepath.Join(tmp, "hold")
	src := writeTemp(t, tmp, "f", swarmPattern(10))
	tp := filepath.Join(tmp, "t")
	if err := runShare([]string{"-store", "disk://" + hold, "-file", src, "-ticket-out", tp, "-name", "NUL.txt"}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmp, "out")
	os.Mkdir(outDir, 0o700)
	if err := runFetch([]string{"-store", "disk://" + hold, "-ticket-file", tp, "-out-dir", outDir}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(outDir)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "swarm-") {
		t.Fatalf("out-dir holds %v, want one swarm-<id>.bin", entries)
	}
}

// A share that fails after the ticket file was claimed (here: the mailbox is
// unreachable, so the first piece cannot be stored) removes the ticket file. A
// ticket left behind would name a share that does not exist.
func TestAFailedShareLeavesNoTicketFile(t *testing.T) {
	tmp := t.TempDir()
	src := writeTemp(t, tmp, "f", swarmPattern(5000))
	tp := filepath.Join(tmp, "ticket")
	err := runShare([]string{"-store", "http://127.0.0.1:1/u/nobody", "-file", src, "-ticket-out", tp}, &bytes.Buffer{}, time.Now)
	if err == nil {
		t.Fatal("a share into an unreachable store reported success")
	}
	if _, statErr := os.Stat(tp); statErr == nil {
		t.Fatalf("the ticket file survived a failed share (%v)", err)
	}
}

// Two spore serve nodes each hold about half the pieces, neither the whole
// file. Fetching through both with -holders delivers it, and the report
// credits both.
func TestFetchFromTwoPartialHoldersOverRealSockets(t *testing.T) {
	tmp := t.TempDir()
	holdA, holdB := filepath.Join(tmp, "a"), filepath.Join(tmp, "b")
	data := swarmPattern(6<<20 + 99)
	src := writeTemp(t, tmp, "f.bin", data)
	tp := filepath.Join(tmp, "ticket")
	if err := runShare([]string{"-store", "disk://" + holdA, "-file", src, "-ticket-out", tp, "-piece-size", "524288"}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}
	tk, err := readTicket(tp, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := store.NewDiskStore(holdA)
	b, _ := store.NewDiskStore(holdB)
	m, err := swarm.OpenManifest(t.Context(), func(_ context.Context, cid [32]byte) ([]byte, error) { return a.Get(cid) }, tk, swarm.FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i, cid := range m.Pieces { // odd pieces move from A to B
		if i%2 == 1 {
			body, _ := a.Get(cid)
			if err := b.Put(cid, body, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := a.Delete(cid); err != nil {
				t.Fatal(err)
			}
		}
	}
	addrA, addrB := serveHold(t, holdA), serveHold(t, holdB)
	var out bytes.Buffer
	dst := filepath.Join(tmp, "out.bin")
	if err := runFetch([]string{"-holders", addrA + ",sporepeer://" + addrB, "-ticket-file", tp, "-out", dst, "-parallel", "3"}, nil, &out); err != nil {
		t.Fatalf("fetch from two partial holders: %v\n%s", err, out.String())
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, data) {
		t.Fatal("bytes differ")
	}
	for _, addr := range []string{addrA, addrB} {
		if !strings.Contains(out.String(), "holder "+addr+" served ") {
			t.Fatalf("report does not credit %s:\n%s", addr, out.String())
		}
	}

	// Either holder alone cannot deliver it.
	if err := runFetch([]string{"-holders", addrA, "-ticket-file", tp, "-out", filepath.Join(tmp, "half")}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("one partial holder delivered the whole file")
	}
	if _, err := os.Stat(filepath.Join(tmp, "half")); err == nil {
		t.Fatal("a failed fetch left its output")
	}
}

func TestHoldersAndParallelFlagsAreChecked(t *testing.T) {
	tmp := t.TempDir()
	tp := writeTemp(t, tmp, "t", []byte(swarm.Ticket{}.String()))
	for name, args := range map[string][]string{
		"holder without a port":  {"-holders", "example.org", "-ticket-file", tp, "-info"},
		"holder listed twice":    {"-holders", "h:1,h:1", "-ticket-file", tp, "-info"},
		"parallel zero":          {"-holders", "h:1", "-ticket-file", tp, "-info", "-parallel", "0"},
		"parallel over the cap":  {"-holders", "h:1", "-ticket-file", tp, "-info", "-parallel", "33"},
		"no store and no holder": {"-ticket-file", tp, "-info"},
	} {
		var u usageError
		if err := runFetch(args, nil, &bytes.Buffer{}); !errors.As(err, &u) {
			t.Errorf("%s: got %v, want a usage error", name, err)
		}
	}
}

// The mycelium path end to end inside one test: two spore serve nodes each hold
// half the file; each publishes a signed holder record; the fetch is given
// nothing but the ticket and the records file (no -store, no -holders).
func TestFetchFromHolderRecordsAlone(t *testing.T) {
	tmp := t.TempDir()
	holdA, holdB := filepath.Join(tmp, "a"), filepath.Join(tmp, "b")
	data := swarmPattern(3<<20 + 5)
	src := writeTemp(t, tmp, "f.bin", data)
	tp := filepath.Join(tmp, "ticket")
	if err := runShare([]string{"-store", "disk://" + holdA, "-file", src, "-ticket-out", tp, "-piece-size", "262144"}, &bytes.Buffer{}, time.Now); err != nil {
		t.Fatal(err)
	}
	tk, _ := readTicket(tp, nil)
	a, _ := store.NewDiskStore(holdA)
	b, _ := store.NewDiskStore(holdB)
	m, err := swarm.OpenManifest(t.Context(), func(_ context.Context, cid [32]byte) ([]byte, error) { return a.Get(cid) }, tk, swarm.FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i, cid := range m.Pieces {
		if i%2 == 1 {
			body, _ := a.Get(cid)
			b.Put(cid, body, time.Now().Add(time.Hour))
			a.Delete(cid)
		}
	}
	addrA, addrB := serveHold(t, holdA), serveHold(t, holdB)

	var topic bytes.Buffer
	if err := runFetch([]string{"-ticket-file", tp, "-print-topic"}, nil, &topic); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(topic.String()) != swarm.Topic(tk) {
		t.Fatalf("-print-topic printed %q", topic.String())
	}
	now := time.Now().Unix()
	kA := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	kB := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	rA, err := swarm.SignHolderRecord(kA, swarm.Topic(tk), addrA, "op-a", "AS1", now-5, now+600)
	if err != nil {
		t.Fatal(err)
	}
	rB, _ := swarm.SignHolderRecord(kB, swarm.Topic(tk), addrB, "op-b", "AS2", now-5, now+600)
	stale, _ := swarm.SignHolderRecord(kB, swarm.Topic(tk), "198.51.100.9:1", "op-c", "AS3", now-1000, now-400)
	recs := writeTemp(t, tmp, "records.json", []byte("["+string(rA)+","+string(rB)+","+string(stale)+"]"))

	var out bytes.Buffer
	dst := filepath.Join(tmp, "out.bin")
	if err := runFetch([]string{"-holder-records", recs, "-ticket-file", tp, "-out", dst}, nil, &out); err != nil {
		t.Fatalf("fetch from records: %v\n%s", err, out.String())
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, data) {
		t.Fatal("bytes differ")
	}
	if !strings.Contains(out.String(), "holder records: 2 valid for this ticket, 1 refused, asking 2") {
		t.Fatalf("report:\n%s", out.String())
	}

	// Records for another ticket are not this ticket's holders.
	other := writeTemp(t, tmp, "other.json", []byte("["+string(mustSign(t, kA, strings.Repeat("ab", 32), addrA, now))+"]"))
	if err := runFetch([]string{"-holder-records", other, "-ticket-file", tp, "-out", filepath.Join(tmp, "x")}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("records for another topic were used")
	}
}

func mustSign(t *testing.T, k ed25519.PrivateKey, topic, ep string, now int64) []byte {
	t.Helper()
	b, err := swarm.SignHolderRecord(k, topic, ep, "op", "AS1", now-5, now+600)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
