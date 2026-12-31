package zano

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
)

// Wallet accesses an authenticated local wallet. No remote URLs, proxies or redirects.
type Wallet struct {
	endpoint string
	secret   []byte
	client   *http.Client
}

func NewWallet(address string, secret []byte) (*Wallet, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" || ap.Port() == 0 || len(secret) == 0 {
		return nil, errors.New("zano: require a loopback IP:port and wallet JWT secret")
	}
	return &Wallet{endpoint: "http://" + ap.String() + "/json_rpc", secret: bytes.Clone(secret),
		client: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second}, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Zano's JWT guide specifies ordinary unpadded base64, not base64url.
func (w *Wallet) token(body []byte) string {
	var salt [32]byte
	rand.Read(salt[:])
	hash := sha256.Sum256(body)
	claims, _ := json.Marshal(map[string]any{"exp": time.Now().Unix() + 60, "salt": hex.EncodeToString(salt[:]), "body_hash": hex.EncodeToString(hash[:])})
	enc := base64.RawStdEncoding.EncodeToString
	unsigned := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc(claims)
	mac := hmac.New(sha256.New, w.secret)
	mac.Write([]byte(unsigned))
	return unsigned + "." + enc(mac.Sum(nil))
}

const pageSize = 50

func (w *Wallet) page(ctx context.Context, offset int) (json.RawMessage, error) {
	return w.call(ctx, "get_recent_txs_and_info3", map[string]any{
		"order": "FROM_BEGIN_TO_END", "offset": offset, "count": pageSize, "exclude_unconfirmed": true, "exclude_mining_txs": false,
	})
}
func (w *Wallet) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "spore", "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Zano-Access-Token", w.token(body))
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("zano: wallet HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	var env struct {
		ID     string
		Result json.RawMessage
		Error  *struct{ Code int }
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &env) != nil || env.ID != "spore" {
		return nil, errors.New("zano: invalid wallet response")
	}
	if env.Error != nil {
		return nil, fmt.Errorf("zano: wallet RPC error %d", env.Error.Code)
	}
	return env.Result, nil
}

// ListIncoming reads a bounded snapshot oldest first. Use raw history
// indices, never the number of Spore messages, to advance pagination.
func (w *Wallet) ListIncoming(ctx context.Context, minHeight uint64) ([]chain.Incoming, error) {
	var out []chain.Incoming
	var total int
	for offset := 0; ; {
		raw, err := w.page(ctx, offset)
		if err != nil {
			return nil, err
		}
		var page struct {
			Total     *int `json:"total_transfers"`
			Last      *int `json:"last_item_index"`
			Transfers []json.RawMessage
		}
		if json.Unmarshal(raw, &page) != nil || page.Total == nil || *page.Total < 0 || *page.Total > 10000 {
			return nil, errors.New("zano: invalid or excessive history count")
		}
		if offset == 0 {
			total = *page.Total
		}
		n := len(page.Transfers)
		if *page.Total != total || n != min(pageSize, total-offset) || (n > 0 && (page.Last == nil || *page.Last != offset+n-1)) {
			return nil, errors.New("zano: incomplete or changing wallet history")
		}
		// An empty v3 wallet omits the transfers array entirely.
		// Never treat an omitted array on a nonempty page as success.
		if total == 0 && page.Transfers == nil {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || fields["transfers"] != nil || page.Last == nil || *page.Last != 0 {
				return nil, errors.New("zano: invalid empty wallet history")
			}
			return nil, nil
		}
		matches, err := DecodeHistoryPage(raw, minHeight)
		if err != nil {
			return nil, err
		}
		out = append(out, matches...)
		offset += n
		if offset == total {
			return out, nil
		}
	}
}
