package main

// EVM carrier for the browser E2 routes.
//
// With -e2-chain evm the daemon never signs a message transaction: it builds
// the frame, records the session, encodes the pointer with the same JSON codec
// the CLI uses for EVM, and hands the browser an UNSIGNED
// MyceliumMailbox.deliver(to, pointer) transaction. The user's own wallet
// (Phantom / MetaMask / Rabby through the extension bridge) supplies `from`,
// pays gas and broadcasts. Receive reads the mailbox's Inbox logs addressed to
// this identity (-evm-address) and decrypts from the body store.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

// webEVMUnsigned is the transaction the browser wallet must sign and send for
// an EVM-carrier message. The daemon never adds `from`: the wallet's own
// address is the sender.
type webEVMUnsigned struct {
	ChainID uint64 `json:"chain_id"`
	To      string `json:"to"`
	Data    string `json:"data"`
	Value   string `json:"value"`
}

func (e *webE2) setEVMFromKit(dir, rpc, mailbox, address string) error {
	if mailbox == "" {
		cfg, err := LoadConfig(filepath.Join(dir, "config.json"))
		if err != nil {
			return err
		}
		if cfg != nil {
			mailbox = cfg.EVMMailbox
		}
	}
	return e.setEVM(rpc, mailbox, address)
}

// setEVM turns on the EVM carrier for the browser E2 routes. All three values
// are validated here so a typo fails at startup, not on the first send.
func (e *webE2) setEVM(rpc, mailbox, address string) error {
	rpc = strings.TrimSpace(rpc)
	if rpc == "" {
		return errors.New("evm: -evm-rpc is empty")
	}
	mb, err := evm.ValidateAddress(mailbox)
	if err != nil {
		return fmt.Errorf("evm: -evm-mailbox: %w", err)
	}
	ad, err := evm.ValidateAddress(address)
	if err != nil {
		return fmt.Errorf("evm: -evm-address: %w", err)
	}
	e.evmRPC, e.evmMailbox, e.evmAddress = rpc, strings.ToLower(mb), strings.ToLower(ad)
	return nil
}

// chainName is the carrier the browser routes use: "dero" by default, "evm"
// after setEVM.
func (e *webE2) chainName() string {
	if e.testWallet != nil {
		return e.testWallet.Name()
	}
	if e.evmRPC != "" {
		return "evm"
	}
	return "dero"
}

func (e *webE2) configureBaseRoute(spec string) error {
	to, inbox, ok := strings.Cut(spec, "=")
	if !ok || !strings.EqualFold(e.evmMailbox, evm.DefaultMailboxContract(8453)) || e.evmMailbox == "" {
		return errors.New("expected DERO_ADDRESS=0xRELAY_INBOX on the Base mailbox")
	}
	recipient, err := routeDeroAddress(to)
	if err != nil {
		return err
	}
	addr, err := evm.ValidateAddress(inbox)
	if err != nil || addr == "0x"+strings.Repeat("0", 40) {
		return errors.New("invalid Base relay inbox")
	}
	e.routeRecipient, e.routeInbox = recipient, addr
	return nil
}

func (e *webE2) evmDestination(addr string) (string, error) {
	if e.routeRecipient != "" && addr == e.routeRecipient {
		return e.routeInbox, nil
	}
	if strings.HasPrefix(addr, "dero") {
		return "", errors.New("no Base route for this DERO contact")
	}
	return evm.ValidateAddress(addr)
}

// sendEVM prepares the first-session frame exactly like the DERO send, then
// returns the unsigned mailbox transaction instead of posting it.
func (e *webE2) sendEVM(ctx context.Context, to, msg string) (*webEVMUnsigned, string, error) {
	if e.evmRPC == "" {
		return nil, "", errors.New("evm carrier is not configured")
	}
	addr, raw, session, err := e.prepareSend(ctx, to, msg)
	if err != nil {
		return nil, "", err
	}
	pp, err := ratchetwire.ParsePointerPayload(raw)
	if err != nil {
		return nil, "", fmt.Errorf("evm: pointer payload: %w", err)
	}
	enc, err := ratchetwire.JSONCodec{}.EncodePointer(pp)
	if err != nil {
		return nil, "", fmt.Errorf("evm: encode pointer: %w", err)
	}
	data, err := evm.DeliverCalldata(addr, enc)
	if err != nil {
		return nil, "", fmt.Errorf("evm: deliver calldata: %w", err)
	}
	eb := evm.NewBackend(e.evmRPC, "evm", e.evmAddress)
	cid, err := eb.ChainID(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("evm: chain id: %w", err)
	}
	if !cid.IsUint64() {
		return nil, "", fmt.Errorf("evm: chain id %s does not fit uint64", cid)
	}
	if d, ok := evm.MailboxDeploymentByAddress(e.evmMailbox); ok && d.ChainID != cid.Uint64() {
		return nil, "", fmt.Errorf("mailbox requires chain %d, RPC reports %s", d.ChainID, cid)
	}
	return &webEVMUnsigned{
		ChainID: cid.Uint64(),
		To:      e.evmMailbox,
		Data:    data,
		Value:   "0x0",
	}, session, nil
}

// Sequence numbers stay decimal strings across the JavaScript boundary.
type baseSlot struct {
	Recipient string `json:"recipient"`
	Sequence  string `json:"sequence"`
}

// recvOnceEVM performs one EVM inbox scan: read Inbox logs addressed to
// e.evmAddress at/after the block cursor, fetch bodies, decrypt, and advance
// the persisted cursor to one past the highest block seen.
func (e *webE2) recvOnceEVM(ctx context.Context) ([]webMsg, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.evmRPC == "" {
		return nil, errors.New("evm carrier is not configured")
	}
	eb := evm.NewBackend(e.evmRPC, "evm", e.evmAddress)
	eb.SetMailbox(e.evmMailbox)
	base := strings.EqualFold(e.evmMailbox, evm.DefaultMailboxContract(8453)) && e.evmMailbox != ""
	if base {
		id, err := eb.ChainID(ctx)
		if err != nil {
			return nil, err
		}
		if !id.IsUint64() || id.Uint64() != 8453 {
			return nil, fmt.Errorf("Base inbox requires chain 8453, RPC reports %s", id)
		}
	}
	var entries []chain.Incoming
	var err error
	maxHeight := e.cursor
	if base {
		entries, maxHeight, err = eb.BaseInboxPage(ctx, e.cursor)
	} else {
		entries, err = eb.ListIncoming(ctx, e.cursor)
	}
	if err != nil {
		return nil, err
	}
	carrier := ratchetwire.ChainCarrier{Chain: eb, Codec: ratchetwire.JSONCodec{}}
	ep, err := ratchetwire.NewDurableEndpoint(e.store, e.states, time.Now())
	if err != nil {
		return nil, err
	}
	out := []webMsg{} // encode as [], never null
	for _, in := range entries {
		if in.TxID == "" {
			continue
		}
		if h := uint64(in.TopoHeight); h >= maxHeight {
			maxHeight = h + 1
		}
		// One Inbox event = one (txid, seq) entry; the mailbox stores each
		// deliver() under the recipient's next sequence number.
		entryID := in.TxID + ":" + in.BurnKey
		if e.seen[entryID] {
			continue
		}
		frame, ptr, ferr := carrier.FetchIncomingE2(e.store, in, time.Now())
		if ferr != nil || !e.walletAllowed(ep, frame) {
			continue
		}
		m, show, decErr := e.ingestFrame(ep, frame, ptr)
		if decErr != nil {
			var pre *ratchetwire.PrekeyRejectedError
			if errors.As(decErr, &pre) {
				fmt.Fprintf(os.Stderr, "web e2 prekey rejected: stage=%s opk=%d txid=%s: %v\n", pre.Stage, pre.OPKID, shortTx(in.TxID), pre.Err)
			}
			continue
		}
		e.seen[entryID] = true
		if !show {
			continue
		}
		m.Txid = in.TxID
		if base && in.BurnKey != "" {
			m.BaseSlot = &baseSlot{Recipient: e.evmAddress, Sequence: in.BurnKey}
		}
		out = append(out, m)
	}
	e.cursor = maxHeight
	_ = os.WriteFile(e.cursorFile, []byte(strconv.FormatUint(e.cursor, 10)), 0o600)
	return out, nil
}
