// Package zec speaks JSON-RPC to a Zallet wallet for the Zcash shielded-memo
// carrier (docs/NETWORK_EXPANSION.md B1 findings).
//
// spore never builds a shielded transaction itself — that needs librustzcash
// and lives in the wallet. This client only:
//
//   - posts a message pointer as the encrypted memo of a shielded output with
//     z_sendmany (hex, up to 512 bytes; the 74-byte pointer fits), and polls
//     the returned operation id with z_getoperationstatus for the txid;
//   - scans z_listtransactions for framed, shielded E2 outputs. The legacy
//     ReceiveMemos helper is separate and does not preserve binary lengths.
//
// Background: zcashd halted 2026-07-18; Zallet is the wallet, Zebra the node.
// Zallet does not implement z_listreceivedbyaddress yet (issue #84) and its
// memos live on z_listtransactions/z_viewtransaction — callers should be ready
// for ReceiveMemos to return an RPC error until that lands.
package zec

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// MaxMemo is the Zcash encrypted memo size: always 512 bytes, zero-padded by
// the wallet. The spore pointer is 74 bytes.
const MaxMemo = 512

// maxResponse caps wallet RPC responses (transactions with memos can be
// chunky); 1 MiB is well above a normal z_listreceivedbyaddress page.
const maxResponse = 1 << 20

// Client is a Zallet (or zcashd-compatible) JSON-RPC client.
type Client struct {
	endpoint string
	user     string
	pass     string
	hc       *http.Client
}

// NormalizeEndpoint accepts a bare host:port (defaults to http://) or a full
// URL, and requires http/https.
func NormalizeEndpoint(endpoint string) (string, error) {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return "", errors.New("zec: empty wallet RPC endpoint")
	}
	if !strings.Contains(e, "://") {
		e = "http://" + e
	}
	u, err := url.Parse(e)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("zec: bad wallet RPC endpoint %q", endpoint)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("zec: wallet RPC endpoint must be http or https, got %q", u.Scheme)
	}
	return strings.TrimRight(e, "/"), nil
}

// NewClient builds a client. user/pass are the wallet's RPC credentials
// (Zallet/zcashd rpcuser/rpcpassword style); they may be empty for a loopback
// wallet with no auth.
func NewClient(endpoint, user, pass string) *Client {
	ep, err := NormalizeEndpoint(endpoint)
	if err != nil {
		ep = strings.TrimRight(endpoint, "/")
	}
	return &Client{endpoint: ep, user: user, pass: pass, hc: &http.Client{Timeout: 60 * time.Second}}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("zec: wallet RPC error %d: %s", e.Code, e.Message)
}

// call performs one JSON-RPC 2.0 request (Zallet is jsonrpsee-based) and
// decodes result into out.
func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("zec: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.user != "" || c.pass != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("zec: wallet RPC unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("zec: read wallet RPC response: %w", err)
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("zec: wallet RPC response exceeds %d bytes", maxResponse)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return errors.New("zec: wallet RPC auth failed (401)")
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("zec: wallet RPC returned non-JSON (status %d): %s", resp.StatusCode, truncate(raw, 120))
	}
	if env.Error != nil {
		return env.Error
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("zec: wallet RPC status %d: %s", resp.StatusCode, truncate(raw, 120))
	}
	if out == nil || len(env.Result) == 0 || string(env.Result) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return fmt.Errorf("zec: decode %s result: %w", method, err)
	}
	return nil
}

// amountPat matches a decimal ZEC amount with at most 8 fractional digits.
var amountPat = regexp.MustCompile(`^\d+(\.\d{1,8})?$`)

// SendMemo asks the wallet to send one shielded output carrying memo (≤512
// bytes, the 74-byte spore pointer in practice) and returns the operation id.
// amountZEC is a decimal string ("0.0001"); pass "" to omit the field (the
// zero-value memo-only pattern is documented by zecd but not verified on
// Zallet, so callers should default to a small amount).
//
// z_sendmany is asynchronous: poll OperationStatus/WaitSend for the txid.
func (c *Client) SendMemo(ctx context.Context, fromAddr, toAddr, amountZEC string, memo []byte) (opid string, err error) {
	if fromAddr == "" || toAddr == "" {
		return "", errors.New("zec: from and to addresses are required")
	}
	if len(memo) == 0 || len(memo) > MaxMemo {
		return "", fmt.Errorf("zec: memo is %d bytes; must be 1..%d", len(memo), MaxMemo)
	}
	if amountZEC != "" && !amountPat.MatchString(amountZEC) {
		return "", fmt.Errorf("zec: amount %q is not a decimal ZEC amount (max 8 decimals)", amountZEC)
	}
	out := map[string]any{
		"address": toAddr,
		"memo":    hex.EncodeToString(memo),
	}
	if amountZEC != "" {
		// z_sendmany wants a JSON number, not a string; the pattern above
		// guarantees this is a bare decimal literal.
		out["amount"] = json.RawMessage(amountZEC)
	}
	if err := c.call(ctx, "z_sendmany", []any{fromAddr, []any{out}, 1, nil, "FullPrivacy"}, &opid); err != nil {
		return "", err
	}
	if opid == "" {
		return "", errors.New("zec: z_sendmany returned no operation id")
	}
	return opid, nil
}

// OperationStatus reports one async operation. status is queued/executing/
// success/failed/cancelled; txid is set on success.
type OperationStatus struct {
	OperationID string `json:"id"`
	Status      string `json:"status"`
	Result      *struct {
		TxID string `json:"txid"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// OperationStatus polls z_getoperationstatus (non-consuming) for one opid.
func (c *Client) OperationStatus(ctx context.Context, opid string) (*OperationStatus, error) {
	var list []OperationStatus
	if err := c.call(ctx, "z_getoperationstatus", []any{[]string{opid}}, &list); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("zec: wallet does not know operation %q", opid)
	}
	if len(list) != 1 || list[0].OperationID != opid {
		return nil, errors.New("zec: mismatched operation status")
	}
	st := list[0]
	if st.Status == "failed" && st.Error != nil {
		return &st, fmt.Errorf("zec: z_sendmany %s failed: %s", opid, st.Error.Message)
	}
	return &st, nil
}

// WaitSend polls until the operation finishes or timeout elapses, and returns
// the transaction id on success. interval ≤ 0 defaults to 500 ms.
func (c *Client) WaitSend(ctx context.Context, opid string, timeout, interval time.Duration) (string, error) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		st, err := c.OperationStatus(ctx, opid)
		if err != nil {
			return "", err
		}
		switch st.Status {
		case "success":
			if st.Result == nil || st.Result.TxID == "" {
				return "", fmt.Errorf("zec: operation %s succeeded without a txid", opid)
			}
			// z_sendmany's success result may carry the txid only; collect the
			// finished operation best-effort so the wallet can evict it.
			_ = c.collectOperation(ctx, opid)
			return st.Result.TxID, nil
		case "failed":
			if st.Error != nil {
				return "", fmt.Errorf("zec: z_sendmany %s failed: %s", opid, st.Error.Message)
			}
			return "", fmt.Errorf("zec: z_sendmany %s failed", opid)
		case "cancelled":
			return "", fmt.Errorf("zec: z_sendmany %s was cancelled", opid)
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("zec: z_sendmany %s still %s after %s", opid, st.Status, timeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(interval):
		}
	}
}

// collectOperation consumes a finished operation (z_getoperationresult removes
// it from the wallet's queue). Best-effort.
func (c *Client) collectOperation(ctx context.Context, opid string) error {
	var raw json.RawMessage
	return c.call(ctx, "z_getoperationresult", []any{[]string{opid}}, &raw)
}

// Memo is one received shielded output as the wallet reports it. Memo is the
// raw 512-byte memo hex (may carry trailing zero padding); Match strips that.
type Memo struct {
	TxID   string  `json:"txid"`
	Amount float64 `json:"amount"`
	Memo   string  `json:"memo"`
}

// ReceiveMemos lists memos received by a wallet-owned shielded address via
// z_listreceivedbyaddress. NOTE (B1 findings): Zallet has not implemented this
// method yet (zcash/zallet#84); expect an RPC error there until it lands.
func (c *Client) ReceiveMemos(ctx context.Context, zaddr string) ([]Memo, error) {
	if zaddr == "" {
		return nil, errors.New("zec: zaddr is required")
	}
	var out []Memo
	if err := c.call(ctx, "z_listreceivedbyaddress", []any{zaddr}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeMemo turns a hex memo field into the unpadded bytes (zero padding is
// automatic on send; the RPC returns the hex of the full field).
func DecodeMemo(hexMemo string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(hexMemo), "0x"))
	if err != nil {
		return nil, fmt.Errorf("zec: memo is not hex: %w", err)
	}
	if len(raw) > MaxMemo {
		return nil, fmt.Errorf("zec: memo is %d bytes (> %d)", len(raw), MaxMemo)
	}
	return bytes.TrimRight(raw, "\x00"), nil
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "…"
	}
	return string(b)
}
