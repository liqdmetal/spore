package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/dero"
)

// Browser wallet routes for `spore web` (the extension side panel's DERO
// balance + send strip). Same trust model as /e2/send and /whisper/send: the
// daemon holds the wallet RPC connection; the browser never sees a key and
// never talks to the wallet directly. Mounted only when the daemon was started
// with -wallet-rpc AND -allow-browser-spend, i.e. the operator already opted
// into browser-initiated spending. Every data route is behind -token when one
// is set (the token check runs before these handlers, see webchat).

// webWalletSendBodyCap bounds POST /wallet/send. The body is {"to","amount"}.
const webWalletSendBodyCap = 4 << 10

// webWalletStatus is the read-only wallet probe: GET /wallet/status.
// It spends nothing, decrypts nothing and never touches the recv cursor.
func webWalletStatus(w http.ResponseWriter, r *http.Request, wrc, wlogin string, canSend bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	u, p := parseLogin(wlogin)
	c := dero.NewClient(wrc, u, p)
	addr, err := c.GetAddress(ctx)
	if err != nil {
		writeJSON(w, map[string]string{"error": "wallet RPC: " + err.Error()})
		return
	}
	bal, unlocked, err := c.GetBalance(ctx)
	if err != nil {
		writeJSON(w, map[string]string{"error": "wallet RPC: " + err.Error()})
		return
	}
	height, _ := c.GetHeight(ctx) // best-effort: a sync height is not money
	writeJSON(w, map[string]any{
		"ok":             true,
		"chain":          "dero",
		"address":        addr,
		"balance":        strconv.FormatUint(bal, 10),
		"balance_human":  formatAmount("dero", bal),
		"unlocked":       strconv.FormatUint(unlocked, 10),
		"unlocked_human": formatAmount("dero", unlocked),
		"height":         height,
		"can_send":       canSend,
	})
}

// webWalletSend sends a plain DERO payment from the local wallet RPC:
// POST /wallet/send body {"to": "dero1…", "amount": "1.25"} (whole units).
// Atomic conversion uses parseAmount("dero", …) — exact, no float math.
func webWalletSend(w http.ResponseWriter, r *http.Request, wrc, wlogin string) {
	var req struct {
		To     string `json:"to"`
		Amount string `json:"amount"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, webWalletSendBodyCap)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "wallet/send request body exceeds the 4 KiB cap", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	to := strings.TrimSpace(req.To)
	if _, err := dero.ValidateAddress(to); err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	atomic, err := parseAmount("dero", req.Amount)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	u, p := parseLogin(wlogin)
	c := dero.NewClient(wrc, u, p)
	txid, err := c.Transfer(ctx, to, atomic, 0)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{
		"txid":         txid,
		"to":           to,
		"amount_human": formatAmount("dero", atomic),
	})
}
