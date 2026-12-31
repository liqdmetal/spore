package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/maildb"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// webE2 is the server-side 0xE2 state for `spore web`, enabled with -e2-dir.
//
// The browser cannot hold the identity key or run the ratchet itself, so the
// server holds the account's E2 material (the same trust model as the existing
// whisper proxy, which already proxies wallet spend and inbox reads). The
// server is YOURS: this is a self-hosted convenience surface, and the docs say
// so. The crypto is unchanged — X3DH + Double Ratchet end to end; the server
// holding the keys is equivalent to the user running the CLI on this box.
type webE2 struct {
	testWallet *testWallet
	mu         sync.Mutex

	dir      string
	identity []byte // identity.key
	spk      []byte // spk.key
	stateKey []byte // state.key

	states *ratchetwire.FileStateStore
	pool   *ratchetwire.OPKPool
	maildb *maildb.MailDB
	store  ratchetwire.BodyStore

	// DERO ring policy for browser E2 posts. Receive does not need it, but
	// keeping it on the endpoint makes the send policy explicit and testable.
	ringSize uint64

	// Recv cursor. Persisted so the browser inbox resumes where it left off
	// across server restarts instead of replaying the whole history.
	cursor     uint64
	cursorFile string
	seen       map[string]bool // delivered identity keys, this process

	// Optional EVM carrier (-e2-chain evm + -evm-rpc/-evm-mailbox/-evm-address).
	// Empty evmRPC = the default DERO carrier. See webe2_evm.go.
	evmRPC         string
	evmMailbox     string
	evmAddress     string
	routeRecipient string
	routeInbox     string
}

func newWebE2(dir, storeURL, storeTok, relayBase string, ringsize ...uint64) (*webE2, error) {
	if dir == "" {
		return nil, errors.New("-e2-dir is empty")
	}
	read := func(name string, n int) ([]byte, error) {
		b, err := readHexFile(filepath.Join(dir, name), n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (run `spore init -dir %s` to create a kit)", name, err, dir)
		}
		return b, nil
	}
	id, err := read("identity.key", 32)
	if err != nil {
		return nil, err
	}
	sk, err := read("spk.key", 32)
	if err != nil {
		return nil, err
	}
	stateKey, err := read("state.key", 32)
	if err != nil {
		return nil, err
	}
	states, err := ratchetwire.NewFileStateStore(filepath.Join(dir, "state"), stateKey)
	if err != nil {
		return nil, err
	}
	pool, err := ratchetwire.NewPersistentOPKPool(filepath.Join(dir, "opk-pool.json"))
	if err != nil {
		return nil, err
	}
	var mdb *maildb.MailDB
	if _, err := os.Stat(filepath.Join(dir, "mail.json")); err == nil {
		mdb, err = maildb.Open(filepath.Join(dir, "mail.json"))
		if err != nil {
			return nil, fmt.Errorf("maildb: %w", err)
		}
	}
	st, err := newE2BodyStore(e2StoreOptions{
		URL: storeURL, Token: storeTok, RelayBase: relayBase,
		KeyFile: filepath.Join(dir, "store.key"),
	})
	if err != nil {
		return nil, err
	}
	ringSize := dero.DefaultSporeRingSize
	if len(ringsize) > 1 {
		return nil, errors.New("web E2 accepts at most one DERO ringsize")
	}
	if len(ringsize) == 1 {
		ringSize = ringsize[0]
	}
	if err := dero.ValidateSporeRingSize(ringSize); err != nil {
		return nil, err
	}
	e := &webE2{
		dir: dir, identity: id, spk: sk, stateKey: stateKey,
		states: states, pool: pool, maildb: mdb, store: st,
		cursorFile: filepath.Join(dir, "recv-cursor"),
		seen:       map[string]bool{},
		ringSize:   ringSize,
	}
	// Resume the cursor.
	if b, err := os.ReadFile(e.cursorFile); err == nil {
		e.cursor, _ = strconv.ParseUint(string(b), 10, 64)
	}
	return e, nil
}

// prepareSend resolves the recipient, checks the pinned sig, picks a
// prekey bundle, advances the ratchet for a first-session frame and records
// the send in the multi-device ledger. It returns the recipient's carrier
// address, the pointer bytes a carrier must post, and the session id. The
// carrier leg is the caller's (DERO posts via wallet RPC, EVM returns an
// unsigned mailbox tx).
func (e *webE2) prepareSend(ctx context.Context, to, msg string) (addr string, raw []byte, session string, err error) {
	if to == "" || msg == "" {
		return "", nil, "", errors.New("to and msg are required")
	}
	maildbPath := filepath.Join(e.dir, "mail.json")
	addr, pinned, err := resolveTo(ctx, to, maildbPath, "")
	if err != nil {
		return "", nil, "", err
	}
	if e.testWallet != nil && e.testWallet.native != nil {
		if err := e.testWallet.native.CheckRecipient(addr); err != nil {
			return "", nil, "", err
		}
	}
	if pinned == "" {
		return "", nil, "", fmt.Errorf("no pinned sig known for %s — the sender must save it once, e.g. `spore msg mail add -invite <token>`; Spore will not guess your trust anchor", to)
	}
	// Resolve the peer's keys from the original contact. Only the outer
	// mailbox destination changes. Reject unmapped routes before storing a body.
	if e.evmRPC != "" {
		addr, err = e.evmDestination(addr)
		if err != nil {
			return "", nil, "", err
		}
	} else if e.testWallet == nil {
		addr, err = e.deroDestination(addr)
		if err != nil {
			return "", nil, "", err
		}
	}
	sig, err := hex.DecodeString(pinned)
	if err != nil || len(sig) != 32 {
		return "", nil, "", errors.New("pinned sig is not 32-byte hex")
	}
	var contact maildb.Contact
	haveContact := false
	if e.maildb != nil {
		if c, ok := contactForTo(maildbPath, to); ok {
			contact, haveContact = c, true
		}
	}
	b, err := pickBundle(ctx, "", "", "", contact, haveContact, fetchBundle,
		func(m string) { fmt.Fprintln(os.Stderr, "web e2:", m) })
	if err != nil {
		return "", nil, "", err
	}
	ep, err := ratchetwire.NewDurableEndpoint(e.store, e.states, time.Now())
	if err != nil {
		return "", nil, "", err
	}
	_, raw, sessID, err := ep.SendFirstSession(e.identity, b, sig, []byte(msg), time.Now().Add(24*time.Hour))
	if err != nil {
		return "", nil, "", err
	}
	// Keep the multi-device ledger current so a second device can detect a
	// collision with this send. Best-effort: a ledger failure must not
	// cancel the message.
	if dev, derr := ratchetwire.LoadOrCreateDevice(filepath.Join(e.dir, "state")); derr == nil {
		_ = ratchetwire.RecordSend(filepath.Join(e.dir, "state"), sessID, dev)
	}
	return addr, raw, hex.EncodeToString(sessID[:]), nil
}

// send delivers one forward-private message over DERO. to is an address or a
// maildb contact nickname; the pinned sig and prekey route come from the
// contact (saved by `spore msg mail add -invite`). Returns txid and session id.
func (e *webE2) send(ctx context.Context, to, msg string, wrc, wlogin string) (txid, session string, err error) {
	addr, raw, session, err := e.prepareSend(ctx, to, msg)
	if err != nil {
		return "", "", err
	}
	u, p := parseLogin(wlogin)
	if e.testWallet != nil {
		res, err := e.testWallet.carrier().PostPointer(ctx, addr, raw, 1)
		return res.TxID, session, err
	}
	deroBackend := dero.NewBackend(dero.NewClient(wrc, u, p))
	if err := deroBackend.SetSporeRingSize(e.ringSize); err != nil {
		return "", "", err
	}
	carrier := ratchetwire.ChainCarrier{
		Chain: deroBackend,
		Codec: ratchetwire.DeroChainCodec{},
	}
	res, err := carrier.PostPointer(ctx, addr, raw, 1)
	if err != nil {
		return "", "", err
	}
	return res.TxID, session, nil
}

// webCard is the structured form of a typed plaintext (money envelope or
// receipt). When Kind is empty the plaintext is an ordinary message and the
// browser renders Text verbatim; otherwise the browser renders a styled card
// from Kind/Summary/Txid/InReplyTo and must NOT display Text (raw JSON).
type webCard struct {
	Kind      string `json:"kind,omitempty"`      // "invoice"|"payment"|"escrow"|"dex"|"receipt"
	Summary   string `json:"summary,omitempty"`   // one-line human summary (same strings the CLI prints)
	Direction string `json:"direction,omitempty"` // "sent"|"received"; empty for receipts
	Amount    string `json:"amount,omitempty"`    // display form, e.g. "5.5"
	Asset     string `json:"asset,omitempty"`     // "dero"|...
	Txid      string `json:"txid,omitempty"`      // settlement txid on the carrier chain
	InReplyTo string `json:"in_reply_to,omitempty"`
}

// classifyWebPlain identifies typed plaintexts riding a ratcheted session.
// It reuses the CLI ingest parsers (parseReceipt, parseMoneyEnvelope,
// parseMoneyRecord) so the CLI and the browser agree on the wire: a change to
// an envelope shape changes both renderings at once. Never fatal: an
// unclassifiable plaintext is an ordinary message.
func classifyWebPlain(plain []byte) webCard {
	if inReplyTo, status, ok := parseReceipt(plain); ok {
		return webCard{Kind: "receipt", Summary: status, InReplyTo: inReplyTo}
	}
	if kind, summary, ok := parseMoneyEnvelope(plain); ok {
		c := webCard{Kind: kind, Summary: summary, Direction: "received"}
		if rec, ok := parseMoneyRecord(plain); ok {
			// Atomic == 0 means "not stated" (dex swaps settle in the pool; the
			// min-out bound was the only promise). Rendering "0" would claim a
			// zero-value settlement about money that did move — omit the chip.
			if rec.Atomic > 0 {
				c.Amount = formatAmount(rec.Asset, rec.Atomic)
			}
			c.Asset = rec.Asset
			c.Txid = rec.TxID
		}
		return c
	}
	return webCard{}
}

// webMsg is one delivered message returned to the browser inbox.
type webMsg struct {
	BaseSlot *baseSlot `json:"base_slot,omitempty"`
	Txid     string    `json:"txid"`
	Text     string    `json:"text"`
	Card     *webCard  `json:"card,omitempty"` // set when the plaintext is a typed envelope
}

// recvOnce performs one inbox scan: fetch incoming entries at/after the cursor,
// decode E2 pointers, fetch bodies, decrypt. Returns the newly delivered
// messages and advances the persisted cursor.
func (e *webE2) recvOnce(ctx context.Context, wrc, wlogin string) ([]webMsg, error) {
	if e.testWallet != nil {
		return e.recvTestWallet(ctx)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	u, p := parseLogin(wlogin)
	client := dero.NewClient(wrc, u, p)
	entries, err := client.GetTransfers(ctx, dero.GetTransfersParams{In: true, MinHeight: e.cursor})
	if err != nil {
		return nil, err
	}
	deroBackend := dero.NewBackend(client)
	if err := deroBackend.SetSporeRingSize(e.ringSize); err != nil {
		return nil, err
	}
	carrier := ratchetwire.ChainCarrier{
		Chain: deroBackend,
		Codec: ratchetwire.DeroChainCodec{},
	}
	ep, err := ratchetwire.NewDurableEndpoint(e.store, e.states, time.Now())
	if err != nil {
		return nil, err
	}
	var out []webMsg
	if entries == nil {
		out = []webMsg{} // encode as [], never null
	}
	maxHeight := e.cursor
	for _, entry := range entries {
		if entry.TXID == "" {
			continue
		}
		if entry.Height >= maxHeight {
			maxHeight = entry.Height + 1
		}
		payload, derr := dero.EntryPayload(entry)
		if derr != nil {
			continue
		}
		inc := chain.Incoming{TxID: entry.TXID, Sender: entry.Sender, Payload: payload}
		// Dedupe by the pointer's identity (the receive path's dedupe rule:
		// one message per identity, not per txid — a pointer may ride several
		// records on chain).
		entryID := dero.EntryIdentity(entry, payload)
		frame, ptr, ferr := carrier.FetchIncomingE2(e.store, inc, time.Now())
		if ferr != nil {
			continue
		}
		// The carrier sender can be a forwarding wallet. Authenticate the
		// inner peer against the receiver's pins before touching the OPK.
		if entryID == "" || e.seen[entryID] || !e.walletAllowed(ep, frame) {
			continue
		}
		m, show, decErr := e.ingestFrame(ep, frame, ptr)
		if decErr != nil {
			var pre *ratchetwire.PrekeyRejectedError
			if errors.As(decErr, &pre) {
				fmt.Fprintf(os.Stderr, "web e2 prekey rejected: stage=%s opk=%d txid=%s: %v\n", pre.Stage, pre.OPKID, shortTx(entry.TXID), pre.Err)
			}
			continue
		}
		e.seen[entryID] = true
		if !show {
			continue
		}
		m.Txid = entry.TXID
		out = append(out, m)
	}
	e.cursor = maxHeight
	if b := []byte(strconv.FormatUint(e.cursor, 10)); len(b) > 0 {
		_ = os.WriteFile(e.cursorFile, b, 0o600)
	}
	return out, nil
}

// ingestFrame decodes one incoming E2 frame and renders it for the browser
// inbox. The bool is false for a frame that carries protocol state only — a
// reply-padding capability — which must never surface as a message.
//
// Decryption goes through the same Endpoint the CLI uses, so a padded reply is
// unpadded exactly once, inside ratchetwire, and Text here is the sender's
// original payload. Nothing downstream may unpad again: a payload that happens
// to look like a padded frame is still ordinary text.
func (e *webE2) ingestFrame(ep *ratchetwire.DurableEndpoint, frame ratchetwire.Frame, ptr ratchetwire.Pointer) (webMsg, bool, error) {
	var plain []byte
	var err error
	switch frame.Kind {
	case ratchetwire.FrameInit:
		plain, err = ep.ReceiveFirstFromOPKPool(e.identity, e.spk, e.pool, frame, mustBody(e.store, ptr))
	case ratchetwire.FrameMessage:
		plain, err = ep.ReceiveNext(ptr, time.Now())
	default:
		err = ratchetwire.ErrLegacyDowngrade
	}
	if err != nil {
		return webMsg{}, false, err
	}
	if ratchetwire.IsControlMessage(plain) {
		return webMsg{}, false, nil
	}
	m := webMsg{Text: string(plain)}
	if card := classifyWebPlain(plain); card.Kind != "" {
		m.Card = &card
	}
	return m, true, nil
}

// mustBody mirrors the CLI's body fetch: the body must be present because the
// frame was decoded against it. A nil body would mean the store lied.
func mustBody(st ratchetwire.BodyStore, p ratchetwire.Pointer) []byte {
	b, err := ratchetwire.GetBody(st, p, time.Now())
	if err != nil {
		return nil
	}
	return b
}
