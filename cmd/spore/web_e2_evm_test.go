package main

// EVM carrier for the browser E2 routes (-e2-chain evm): /e2/send must hand
// the browser an UNSIGNED MyceliumMailbox.deliver() transaction carrying a
// real JSON pointer, and /e2/recv must scan Inbox logs through the stub RPC,
// advance the block cursor, and answer []. These arms drive the real binary
// against a stub JSON-RPC node.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

const (
	evmTestMailbox = "0x2222222222222222222222222222222222222222"
	evmTestAddress = "0x1111111111111111111111111111111111111111"
)

func TestWebE2SetEVMValidatesConfiguration(t *testing.T) {
	e := &webE2{}
	if e.chainName() != "dero" {
		t.Fatalf("default chain = %q, want dero", e.chainName())
	}
	if err := e.setEVM("http://127.0.0.1:8545", evmTestMailbox, evmTestAddress); err != nil {
		t.Fatalf("setEVM with valid values: %v", err)
	}
	if e.chainName() != "evm" {
		t.Fatalf("chain after setEVM = %q, want evm", e.chainName())
	}
	if e.evmMailbox != evmTestMailbox || e.evmAddress != evmTestAddress {
		t.Fatalf("stored mailbox/address = %q/%q", e.evmMailbox, e.evmAddress)
	}
	for _, tc := range []struct{ name, rpc, mailbox, address string }{
		{"empty rpc", "", evmTestMailbox, evmTestAddress},
		{"short mailbox", "http://127.0.0.1:8545", "0x1234", evmTestAddress},
		{"dero address", "http://127.0.0.1:8545", evmTestMailbox, "dero1qywrzl2mc2juju4ryqassffu47pmevmns909jnrq9jurdpveyvh27qgke8uqz"},
	} {
		if err := (&webE2{}).setEVM(tc.rpc, tc.mailbox, tc.address); err == nil {
			t.Errorf("setEVM accepted %s", tc.name)
		}
	}
}

// The unsigned deliver() calldata is ABI-shaped and carries the JSON pointer
// the CLI's EVM carrier would post: selector || to || offset 64 || len || data.
func TestEVMUnsignedDeliverCalldataCarriesJSONPointer(t *testing.T) {
	pp := ratchetwire.PointerPayload{
		Version:      ratchetwire.PointerV1,
		Route:        [32]byte{7},
		CID:          [32]byte{9},
		BurnDeadline: 2000000000,
	}
	enc, err := ratchetwire.JSONCodec{}.EncodePointer(pp)
	if err != nil {
		t.Fatalf("EncodePointer: %v", err)
	}
	data, err := evm.DeliverCalldata(evmTestAddress, enc)
	if err != nil {
		t.Fatalf("DeliverCalldata: %v", err)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(data, "0x"))
	if err != nil {
		t.Fatalf("calldata is not hex: %v", err)
	}
	if len(raw) < 4+96 {
		t.Fatalf("calldata too short: %d bytes", len(raw))
	}
	body := raw[4:]
	if got := hex.EncodeToString(body[12:32]); got != strings.TrimPrefix(evmTestAddress, "0x") {
		t.Fatalf("calldata to word = %s, want %s", got, strings.TrimPrefix(evmTestAddress, "0x"))
	}
	if got := hex.EncodeToString(body[32:64]); got != strings.Repeat("0", 62)+"40" {
		t.Fatalf("calldata offset word = %s, want 64", got)
	}
	if got := hex.EncodeToString(body[64:96]); got != fmt.Sprintf("%064x", len(enc)) {
		t.Fatalf("calldata length word = %s, want %d", got, len(enc))
	}
	payload := body[96 : 96+len(enc)]
	got, ok := ratchetwire.JSONCodec{}.DecodePointer(payload)
	if !ok {
		t.Fatalf("DecodePointer rejected the payload %q", payload)
	}
	if got.Route != pp.Route || got.CID != pp.CID || got.BurnDeadline != pp.BurnDeadline {
		t.Fatalf("roundtripped pointer = route %x cid %x deadline %d", got.Route, got.CID, got.BurnDeadline)
	}
}

// stubEVMNode answers the three JSON-RPC methods the EVM carrier calls:
// eth_chainId (Base = 0x2105), eth_getLogs (one Inbox log for our address at
// block 0x10) and eth_call read() (a valid JSON pointer payload). The body
// store has no such frame, so the scan must skip it and still advance the
// block cursor to 0x11.
func stubEVMNode(t *testing.T, chainCalls *int32) *httptest.Server {
	t.Helper()
	const payload = `{"v":1,"r":"0101010101010101010101010101010101010101010101010101010101010101","c":"0202020202020202020202020202020202020202020202020202020202020202","d":2000000000}`
	hexPayload := hex.EncodeToString([]byte(payload))
	callReturn := "0x" +
		strings.Repeat("0", 64) + // word0 from
		strings.Repeat("0", 64) + // word1 blockNumber
		fmt.Sprintf("%064x", 96) + // word2 offset past the three return words
		fmt.Sprintf("%064x", len(payload)) + // word3 length
		hexPayload + strings.Repeat("0", (64-len(hexPayload)%64)%64)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params []struct {
				Topics  []string `json:"topics"`
				Address string   `json:"address"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "eth_chainId":
			if chainCalls != nil {
				atomic.AddInt32(chainCalls, 1)
			}
			result = "0x2105"
		case "eth_getLogs":
			// Echo the filter's Inbox topic and mailbox address so the stub
			// matches whatever keccak topic the contract ABI defines.
			inboxTopic := "0x" + strings.Repeat("aa", 32)
			filterAddr := evmTestMailbox
			if len(req.Params) > 0 {
				if len(req.Params[0].Topics) > 0 {
					inboxTopic = req.Params[0].Topics[0]
				}
				if req.Params[0].Address != "" {
					filterAddr = req.Params[0].Address
				}
			}
			result = []map[string]any{{
				"address": filterAddr,
				"topics": []string{
					inboxTopic,
					"0x000000000000000000000000" + strings.TrimPrefix(evmTestAddress, "0x"),
					"0x" + strings.Repeat("bb", 32), // from
					"0x" + strings.Repeat("00", 31) + "01", // seq 1
				},
				"data":            "0x",
				"blockNumber":     "0x10",
				"transactionHash": "0x" + strings.Repeat("dd", 32),
				"logIndex":        "0x0",
				"removed":         false,
			}}
		case "eth_call":
			result = callReturn
		default:
			result = nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
}

func TestWebBaseNostrKit(t *testing.T) {
	cfg := initIntoTempHome(t, "-chain", "evm", "-store", "nostr://nos.lol")
	if _, err := newWebE2(cfg.Dir, cfg.Store, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.StoreKey); err != nil {
		t.Fatal(err)
	}
	if _, err := newWebE2(cfg.Dir, cfg.Store, "", ""); err == nil {
		t.Fatal("missing dedicated store key should fail")
	}
}

func TestWebE2EVMCarrierServesUnsignedRequestsAndScansLogs(t *testing.T) {
	bin := buildSporeBinary(t)
	kit := filepath.Join(t.TempDir(), "kit")
	c, err := exec.Command(bin, "init", "-dir", kit, "-chain", "evm").CombinedOutput()
	if err != nil {
		t.Fatalf("spore init -chain evm failed: %v\n%s", err, c)
	}

	var chainCalls int32
	stub := stubEVMNode(t, &chainCalls)
	defer stub.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a port: %v", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	ln.Close()

	cmd := exec.Command(bin, "web", "-listen", addr, "-e2-dir", kit,
		"-store", "disk://"+filepath.Join(kit, "bodies"),
		"-e2-chain", "evm", "-evm-rpc", stub.URL,
		"-evm-mailbox", evmTestMailbox, "-evm-address", evmTestAddress)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting spore web: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	base := "http://" + addr
	deadline := time.Now().Add(25 * time.Second)
	up := false
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			up = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Fatalf("spore web -e2-chain evm never accepted a connection; output:\n%s", out.String())
	}

	// /e2/status: EVM carrier is ready without the DERO wallet gate.
	code, body := doWeb(t, "GET", base+"/e2/status", "", "")
	if code != 200 {
		t.Fatalf("GET /e2/status = %d, want 200; body=%s", code, trunc(body, 200))
	}
	m := webStatusJSON(t, body)
	if m["e2"] != true || m["chain"] != "evm" || m["evm"] != true || m["can_send"] != true || m["can_recv"] != true || m["wallet"] != false {
		t.Fatalf("/e2/status in EVM mode = %v, want e2:true chain:evm evm:true can_send:true can_recv:true wallet:false", m)
	}

	// /e2/send is mounted (no DERO gate) and refuses an unknown recipient
	// with an error, not the gate's 404 / "E2 disabled" answer.
	code, body = doWeb(t, "POST", base+"/e2/send", "", `{"to":"ghost","msg":"hi"}`)
	if code != 200 || strings.Contains(body, "E2 disabled") {
		t.Fatalf("POST /e2/send in EVM mode = %d %s — route is not mounted", code, trunc(body, 200))
	}
	if !strings.Contains(body, `"error"`) {
		t.Fatalf("POST /e2/send to an unknown recipient = %s, want an error field", trunc(body, 200))
	}

	// /e2/recv: scans the stub's Inbox log, cannot fetch the body, answers
	// [], and advances the persisted block cursor past 0x10.
	code, body = doWeb(t, "GET", base+"/e2/recv", "", "")
	if code != 200 {
		t.Fatalf("GET /e2/recv in EVM mode = %d, want 200; body=%s", code, trunc(body, 300))
	}
	if strings.TrimSpace(body) != "[]" {
		t.Fatalf("GET /e2/recv with a missing body = %q, want []", trunc(body, 200))
	}
	cur, rerr := os.ReadFile(filepath.Join(kit, "recv-cursor"))
	if rerr != nil {
		t.Fatalf("recv-cursor was not written: %v", rerr)
	}
	if strings.TrimSpace(string(cur)) != "17" {
		t.Fatalf("recv-cursor = %q, want 17 (block 0x10 + 1)", strings.TrimSpace(string(cur)))
	}
	if atomic.LoadInt32(&chainCalls) != 0 {
		t.Fatalf("eth_chainId called %d times before any send", chainCalls)
	}
}

// Missing EVM settings must fail at startup, not on the first send.
func TestWebE2EVMChainWithoutSettingsFailsAtStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildSporeBinary(t)
	kit := filepath.Join(t.TempDir(), "kit")
	if c, err := exec.Command(bin, "init", "-dir", kit).CombinedOutput(); err != nil {
		t.Fatalf("spore init: %v\n%s", err, c)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	cmd := exec.Command(bin, "web", "-listen", addr, "-e2-dir", kit,
		"-store", "disk://"+filepath.Join(kit, "bodies"), "-e2-chain", "evm")
	c, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("spore web -e2-chain evm without -evm-rpc started anyway:\n%s", c)
	}
	if !strings.Contains(string(c), "evm") {
		t.Fatalf("startup error does not mention evm: %s", trunc(string(c), 200))
	}
}
