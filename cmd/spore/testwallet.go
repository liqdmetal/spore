package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/penumbra"
	"github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/zano"
)

// A trusted local wallet owns signing, node selection and the test payment.
// Only the canonical encrypted-note memo or wallet comment crosses stdin.
type testWallet struct {
	network, path string
	native        *zano.Testnet
}
type walletRequest struct {
	Network string `json:"network"`
	Action  string `json:"action"`
	To      string `json:"to,omitempty"`
	Memo    []byte `json:"shielded_memo,omitempty"`
	Comment string `json:"comment,omitempty"`
	Min     uint64 `json:"min_height,omitempty"`
}
type walletNote struct {
	ID     string `json:"txid"`
	Height uint64 `json:"height"`
	Memo   []byte `json:"shielded_memo"`
	Text   string `json:"memo_text,omitempty"`
}
type walletReply struct {
	Network string          `json:"network"`
	Address string          `json:"address"`
	Height  uint64          `json:"height"`
	ID      string          `json:"txid"`
	Notes   []walletNote    `json:"notes"`
	History json.RawMessage `json:"history"`
}

func newTestWallet(network, path string) (*testWallet, error) {
	if (network != "namada" && network != "zano" && network != "penumbra") || !filepath.IsAbs(path) {
		return nil, errors.New("choose namada, penumbra or zano and an absolute -test-wallet path")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("test wallet executable missing")
	}
	return &testWallet{network: network, path: path}, nil
}
func (w *testWallet) Name() string { return w.network }
func (w *testWallet) carrier() ratchetwire.ChainCarrier {
	return ratchetwire.ChainCarrier{Chain: w, Codec: ratchetwire.CanonicalChainCodec{}}
}

type walletOutput struct{ buf bytes.Buffer }

func (o *walletOutput) Write(p []byte) (int, error) {
	if len(p) > (1<<20)-o.buf.Len() {
		return 0, errors.New("wallet response too large")
	}
	return o.buf.Write(p)
}
func (w *testWallet) call(ctx context.Context, q walletRequest) (walletReply, error) {
	q.Network = w.network
	raw, err := json.Marshal(q)
	if err != nil {
		return walletReply{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.path)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(raw)
	var out walletOutput
	cmd.Stdout = &out
	var r walletReply
	if cmd.Run() != nil || json.Unmarshal(out.buf.Bytes(), &r) != nil || r.Network != w.network {
		return walletReply{}, errors.New("test wallet failed or network mismatch; check history before retrying any payment")
	}
	return r, nil
}
func (w *testWallet) Address(ctx context.Context) (string, error) {
	if w.native != nil {
		a, _, err := w.native.Status(ctx)
		return a, err
	}
	r, err := w.call(ctx, walletRequest{Action: "status"})
	if err == nil && r.Address == "" {
		err = errors.New("test wallet address missing")
	}
	return r.Address, err
}
func (w *testWallet) Height(ctx context.Context) (uint64, error) {
	if w.native != nil {
		_, h, err := w.native.Status(ctx)
		return h, err
	}
	r, err := w.call(ctx, walletRequest{Action: "status"})
	return r.Height, err
}
func validWalletID(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil
}
func (w *testWallet) PostPayload(ctx context.Context, to string, p chain.Payload, hint uint64) (chain.PostResult, error) {
	var zero chain.PostResult
	if hint > 1 || to == "" || strings.ContainsAny(to, " \t\r\n") {
		return zero, errors.New("invalid test payment or address")
	}
	if w.native != nil {
		return w.native.Post(ctx, to, p)
	}
	q := walletRequest{Action: "post", To: to}
	var err error
	if w.network == "penumbra" {
		if len(to) != 143 || !strings.HasPrefix(to, "penumbra1") {
			return zero, errors.New("standard Penumbra lab address required")
		}
		q.Comment, err = penumbra.EncodeMemo(p)
	} else if w.network == "namada" {
		if !strings.HasPrefix(to, "znam1") {
			return zero, errors.New("shielded payment address required")
		}
		q.Memo, err = ratchetwire.EncodeNoteMemo(p)
	} else {
		if !strings.HasPrefix(to, "Zx") || len(to) != 97 {
			return zero, errors.New("standard test wallet address required")
		}
		q.Comment, err = zano.EncodeComment(p)
	}
	if err != nil {
		return zero, err
	}
	r, err := w.call(ctx, q)
	if err != nil {
		return zero, err
	}
	if !validWalletID(r.ID) {
		return zero, errors.New("unknown submission result; check wallet history before retrying")
	}
	return chain.PostResult{TxID: r.ID}, nil
}
func (w *testWallet) ListIncoming(ctx context.Context, min uint64) ([]chain.Incoming, error) {
	if w.native != nil {
		return w.native.ListIncoming(ctx, min)
	}
	r, err := w.call(ctx, walletRequest{Action: "list", Min: min})
	if err != nil {
		return nil, err
	}
	if w.network == "zano" {
		return zano.DecodeHistoryPage(r.History, min)
	}
	if r.Notes == nil {
		return nil, errors.New("wallet notes missing")
	}
	var rows []chain.Incoming
	seen := map[string]bool{}
	for _, note := range r.Notes {
		var p chain.Payload
		var ok bool
		if w.network == "penumbra" {
			decoded, err := penumbra.DecodeMemo(note.Text)
			p, ok = decoded, err == nil && len(note.Memo) == 0
		} else {
			p, ok = ratchetwire.DecodeNoteMemo(note.Memo)
		}
		if !ok || !validWalletID(note.ID) || note.Height == 0 || note.Height < min || seen[string(p)] {
			continue
		}
		seen[string(p)] = true
		rows = append(rows, chain.Incoming{TxID: note.ID, ScanHeight: note.Height, Payload: p})
	}
	return rows, nil
}
func (e *webE2) recvTestWallet(ctx context.Context) ([]webMsg, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, err := e.testWallet.ListIncoming(ctx, 0)
	if err != nil {
		return nil, err
	}
	ep, err := ratchetwire.NewDurableEndpoint(e.store, e.states, time.Now())
	if err != nil {
		return nil, err
	}
	out := []webMsg{}
	for _, row := range rows {
		id := string(row.Payload)
		if e.seen[id] {
			continue
		}
		frame, ptr, err := e.testWallet.carrier().FetchIncomingE2(e.store, row, time.Now())
		if err != nil {
			continue
		}
		if !e.walletAllowed(ep, frame) {
			continue
		}
		m, show, err := e.ingestFrame(ep, frame, ptr)
		if err != nil {
			continue
		}
		e.seen[id] = true
		if show {
			m.Txid = row.TxID
			out = append(out, m)
		}
	}
	return out, nil
}
func (e *webE2) walletAllowed(ep *ratchetwire.DurableEndpoint, frame ratchetwire.Frame) bool {
	var ik [32]byte
	switch frame.Kind {
	case ratchetwire.FrameInit:
		hs, err := frame.HandshakeMessage()
		if err != nil {
			return false
		}
		ik = hs.IKPub
	case ratchetwire.FrameMessage:
		s := ep.Sessions.Get(frame.SessionID)
		if s == nil {
			return false
		}
		var ok bool
		ik, ok = s.PeerIdentity()
		if !ok {
			return false
		}
	default:
		return false
	}
	g := e2Ingestor{mdb: e.maildb}
	addr, pinned, err := g.pinnedContact(ik)
	return err == nil && pinned && addr != "" && g.Allowed(addr)
}
