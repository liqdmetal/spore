// Package zano handles wallet-decrypted Zano comments. It never submits a
// transfer or treats a remote address or comment as a sender credential.
package zano

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

const commentPrefix = "spore:e2:"

// EncodeComment encodes a pointer for the wallet transfer comment field.
// It must not be used as a public payment ID or service attachment.
func EncodeComment(p chain.Payload) (string, error) {
	if _, err := ratchetwire.ParsePointerPayload(p); err != nil {
		return "", err
	}
	return commentPrefix + base64.RawURLEncoding.EncodeToString(p), nil
}

type transfer struct {
	Hash    string `json:"tx_hash"`
	Height  uint64 `json:"height"`
	Comment string `json:"comment"`
	Mining  bool   `json:"is_mining"`
	Service bool   `json:"is_service"`
	Groups  []struct {
		Parts []struct {
			Income bool   `json:"is_income"`
			Amount uint64 `json:"amount"`
		} `json:"subtransfers"`
	} `json:"subtransfers_by_pid"`
}

// Match only an unambiguous single incoming payment. Mixed direction
// transactions, change and self-transfers are not a reliable inbox.
func (t transfer) incoming() bool {
	if len(t.Groups) != 1 || len(t.Groups[0].Parts) != 1 {
		return false
	}
	part := t.Groups[0].Parts[0]
	return part.Income && part.Amount > 0
}

// DecodeHistoryPage consumes the result object of get_recent_txs_and_info3.
// The caller owns pagination. This is not a wallet RPC client.
func DecodeHistoryPage(result []byte, minHeight uint64) ([]chain.Incoming, error) {
	var page struct {
		Transfers []transfer `json:"transfers"`
	}
	if len(result) > 1<<20 || json.Unmarshal(result, &page) != nil || page.Transfers == nil {
		return nil, errors.New("zano: invalid or oversized wallet history page")
	}
	var out []chain.Incoming
	for _, t := range page.Transfers {
		if t.Height == 0 || t.Height < minHeight || t.Mining || t.Service || !t.incoming() || len(t.Hash) != 64 {
			continue
		}
		if _, err := hex.DecodeString(t.Hash); err != nil {
			continue
		}
		data, ok := strings.CutPrefix(t.Comment, commentPrefix)
		if !ok || len(data) > base64.RawURLEncoding.EncodedLen(255) {
			continue
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(data)
		if err != nil {
			continue
		}
		canonical, err := EncodeComment(raw)
		if err != nil || canonical != t.Comment {
			continue
		}
		out = append(out, chain.Incoming{TxID: strings.ToLower(t.Hash), ScanHeight: t.Height, Payload: raw})
	}
	return out, nil
}
