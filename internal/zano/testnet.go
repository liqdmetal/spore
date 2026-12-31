package zano

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/liqdmetal/spore/internal/chain"
)

const payment = 100_000_000_000
const fee = 10_000_000_000

var testAddress = regexp.MustCompile("^Zx[1-9A-HJ-NP-Za-km-z]{95}$")

// Testnet pairs one wallet with a local node. Empty recipient disables spending.
type Testnet struct {
	wallet                   *Wallet
	node, address, recipient string
}

func NewTestnet(wallet, node, address, recipient string, secret []byte) (*Testnet, error) {
	if len(secret) < 32 || !testAddress.MatchString(address) || recipient == address || recipient != "" && !testAddress.MatchString(recipient) {
		return nil, errors.New("zano: invalid testnet wallet, recipient or JWT secret")
	}
	w, err := NewWallet(wallet, secret)
	if err != nil {
		return nil, err
	}
	if _, err := NewWallet(node, secret); err != nil || node == wallet {
		return nil, errors.New("zano: separate loopback node required")
	}
	return &Testnet{w, "http://" + node + "/getinfo", address, recipient}, nil
}
func (t *Testnet) CanSend() bool { return t.recipient != "" }
func (t *Testnet) Status(ctx context.Context) (string, uint64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.node, strings.NewReader(`{"flags":4294967295}`))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := t.wallet.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var n struct {
		Status, Version string
		Height          uint64
		Tip             uint64 `json:"max_net_seen_height"`
		Peers           int    `json:"synchronized_connections_count"`
	}
	if err != nil || r.StatusCode != 200 || len(b) >= 1<<20 || json.Unmarshal(b, &n) != nil || n.Status != "OK" || !strings.Contains(n.Version, "[testnet-") || n.Height == 0 || n.Height != n.Tip || n.Peers < 1 {
		return "", 0, errors.New("zano: synchronized testnet node required")
	}
	raw, err := t.wallet.call(ctx, "getaddress", struct{}{})
	if err != nil {
		return "", 0, err
	}
	var a struct{ Address string }
	if json.Unmarshal(raw, &a) != nil || a.Address != t.address {
		return "", 0, errors.New("zano: wallet address mismatch")
	}
	return a.Address, n.Height, nil
}
func (t *Testnet) ListIncoming(ctx context.Context, min uint64) ([]chain.Incoming, error) {
	if _, _, err := t.Status(ctx); err != nil {
		return nil, err
	}
	return t.wallet.ListIncoming(ctx, min)
}
func (t *Testnet) CheckRecipient(to string) error {
	if !t.CanSend() || to != t.recipient {
		return errors.New("zano: recipient not enabled in testnet config")
	}
	return nil
}
func (t *Testnet) Post(ctx context.Context, to string, p chain.Payload) (chain.PostResult, error) {
	var zero chain.PostResult
	if err := t.CheckRecipient(to); err != nil {
		return zero, err
	}
	comment, err := EncodeComment(p)
	if err != nil {
		return zero, err
	}
	if _, _, err = t.Status(ctx); err != nil {
		return zero, err
	}
	raw, err := t.wallet.call(ctx, "getbalance", struct{}{})
	if err != nil {
		return zero, err
	}
	var balance struct {
		Unlocked uint64 `json:"unlocked_balance"`
	}
	if json.Unmarshal(raw, &balance) != nil || balance.Unlocked < payment+fee {
		return zero, errors.New("zano: need 0.11 unlocked tZANO")
	}
	raw, err = t.wallet.call(ctx, "transfer", map[string]any{"destinations": []any{map[string]any{"address": to, "amount": payment}}, "fee": fee, "mixin": 10, "comment": comment})
	var result struct {
		Hash string `json:"tx_hash"`
	}
	if err == nil && json.Unmarshal(raw, &result) == nil && len(result.Hash) == 64 {
		if _, err = hex.DecodeString(result.Hash); err == nil && result.Hash != strings.Repeat("0", 64) {
			return chain.PostResult{TxID: result.Hash}, nil
		}
	}
	return zero, errors.New("zano: submission uncertain; check wallet history before retrying")
}
