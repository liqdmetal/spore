package zec

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// ZIP 302 arbitrary data. The length byte preserves binary pointer suffixes
// (including zero bytes in the little-endian deadline or the locator).
const prefix = "\xffSPORE"

type Carrier struct {
	wallet        *Client
	from, account string
}

func shielded(s string) bool {
	return len(s) >= 40 && (strings.HasPrefix(s, "utest1") || strings.HasPrefix(s, "ztestsapling1"))
}

func NewCarrier(endpoint, login, from, account string) (*Carrier, error) {
	ep, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if !shielded(from) || account == "" {
		return nil, errors.New("zec: require shielded testnet -from and -zec-account (Zallet account UUID)")
	}
	user, pass, _ := strings.Cut(login, ":")
	return &Carrier{NewClient(ep, user, pass), from, account}, nil
}

func (*Carrier) Name() string                              { return "zec" }
func (c *Carrier) Address(context.Context) (string, error) { return c.from, nil }
func (*Carrier) Height(context.Context) (uint64, error) {
	return 0, errors.New("zec: no chain tip via wallet history")
}

func (c *Carrier) PostPayload(ctx context.Context, to string, p chain.Payload, hint uint64) (chain.PostResult, error) {
	if !shielded(to) || hint != 1 {
		return chain.PostResult{}, errors.New("zec: only shielded testnet E2 postage supported")
	}
	if _, err := ratchetwire.ParsePointerPayload(p); err != nil {
		return chain.PostResult{}, err
	}
	memo := append([]byte(prefix), byte(len(p)))
	op, err := c.wallet.SendMemo(ctx, c.from, to, "0.00000001", append(memo, p...))
	if err != nil {
		return chain.PostResult{}, err
	}
	id, err := c.wallet.WaitSend(ctx, op, 3*time.Minute, 0)
	if err != nil {
		return chain.PostResult{}, fmt.Errorf("zec: check wallet operation %s before retrying: %w", op, err)
	}
	return chain.PostResult{TxID: id}, nil
}

func pointerMemo(s string) chain.Payload {
	if len(s) != 2*MaxMemo {
		return nil
	}
	raw, err := hex.DecodeString(s)
	if err != nil || !bytes.HasPrefix(raw, []byte(prefix)) {
		return nil
	}
	start := len(prefix) + 1
	end := start + int(raw[start-1])
	if len(bytes.Trim(raw[end:], "\x00")) != 0 {
		return nil
	}
	p := raw[start:end]
	if _, err := ratchetwire.ParsePointerPayload(p); err != nil {
		return nil
	}
	return p
}

type walletTx struct {
	ID      string `json:"txid"`
	Account string `json:"account_uuid"`
	Height  uint32 `json:"mined_height"`
	Outputs []struct {
		Pool   string `json:"pool"`
		To     string `json:"to_account"`
		Change bool   `json:"is_change"`
		Memo   string `json:"memo"`
	} `json:"outputs"`
}

// Scan the selected account, including diversified addresses. A shielded
// output provides no sender address. E2 must identify the pinned peer.
func (c *Carrier) ListIncoming(ctx context.Context, minHeight uint64) ([]chain.Incoming, error) {
	const limit = 50
	var in []chain.Incoming
	for offset := 0; ; offset += limit {
		if offset >= 10000 {
			return nil, errors.New("zec: history exceeds scan limit, select a more recent start height")
		}
		var page []walletTx
		if err := c.wallet.call(ctx, "z_listtransactions", []any{c.account, minHeight, nil, offset, limit}, &page); err != nil {
			return nil, err
		}
		if page == nil || len(page) > limit {
			return nil, errors.New("zec: invalid history page")
		}
		for _, tx := range page {
			if tx.ID == "" || tx.Account != c.account || tx.Height == 0 || uint64(tx.Height) < minHeight {
				continue
			}
			for _, out := range tx.Outputs {
				if out.To != c.account || out.Change || (out.Pool != "sapling" && out.Pool != "orchard" && out.Pool != "ironwood") {
					continue
				}
				if p := pointerMemo(out.Memo); p != nil {
					in = append(in, chain.Incoming{TxID: tx.ID, TopoHeight: int64(tx.Height), ScanHeight: uint64(tx.Height), Payload: p})
				}
			}
		}
		if len(page) < limit {
			return in, nil
		}
	}
}
