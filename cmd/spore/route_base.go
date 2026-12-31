package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func routeBaseAddress(raw string) (string, error) {
	addr, err := evm.ValidateAddress(raw)
	if err != nil || addr == "0x"+strings.Repeat("0", 40) {
		return "", errors.New("expected a nonzero Base address")
	}
	return addr, nil
}

func (e *webE2) configureDeroRoute(spec string) error {
	target, inbox, ok := strings.Cut(spec, "=")
	if !ok {
		return errors.New("expected 0xBASE_ADDRESS=DERO_RELAY_INBOX")
	}
	target, err := routeBaseAddress(target)
	if err != nil {
		return err
	}
	inbox, err = routeDeroAddress(inbox)
	if err != nil {
		return err
	}
	e.routeRecipient, e.routeInbox = target, inbox
	return nil
}

func (e *webE2) deroDestination(addr string) (string, error) {
	if e.routeRecipient != "" && strings.EqualFold(addr, e.routeRecipient) {
		return e.routeInbox, nil
	}
	if strings.HasPrefix(strings.ToLower(addr), "0x") {
		return "", errors.New("no DERO route for this Base contact")
	}
	return dero.ValidateAddress(addr)
}

// Wallets return a CBOR map, which has no field order. Restore the E2 v1
// encoder's order before strict transcoding, preserving every typed field.
func routeDeroPayload(entry dero.Entry) ([]byte, error) {
	wire, err := dero.EntryPayload(entry)
	if err != nil {
		return nil, err
	}
	args, err := dero.PayloadToArgs(wire)
	if err != nil {
		return nil, err
	}
	const order = "WRCD"
	sort.Slice(args, func(i, j int) bool {
		return strings.Index(order, args[i].Name) < strings.Index(order, args[j].Name)
	})
	return dero.ArgsToPayload(args)
}

// The operator supplies a single agreed transaction ID out of band. Do not
// infer a destination or authorize a payment from wallet-provided metadata.
func routeToBase(ctx context.Context, w io.Writer, rpc, wallet, tx, sender, inbox, from, to, journal string, submit, outgoing bool) error {
	if !localRouteRPC(wallet) || tx == "" || len(tx) > 128 || strings.IndexFunc(tx, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-')
	}) >= 0 {
		return errors.New("expected source -tx and HTTP loopback -wallet-rpc with port")
	}
	if submit && (!localRouteRPC(rpc) || journal == "") {
		return errors.New("Base submission requires -journal and a loopback HTTP signing RPC")
	}
	var err error
	if sender, err = routeDeroAddress(sender); err != nil {
		return fmt.Errorf("dero-sender: %w", err)
	}
	if inbox, err = routeDeroAddress(inbox); err != nil {
		return fmt.Errorf("dero-inbox: %w", err)
	}
	if to, err = routeBaseAddress(to); err != nil {
		return fmt.Errorf("base-to: %w", err)
	}
	if from, err = routeBaseAddress(from); err != nil {
		return fmt.Errorf("base-from: %w", err)
	}
	user, pass := parseLogin(os.Getenv("SPORE_ROUTE_LOGIN"))
	src := dero.NewClient(wallet, user, pass)
	actual, err := src.GetAddress(ctx)
	if err != nil {
		return err
	}
	if sender == inbox {
		return errors.New("DERO sender and relay must be distinct")
	}
	if outgoing && actual != sender {
		return errors.New("outgoing verification requires the DERO sender's wallet")
	}
	if !outgoing && actual != inbox {
		return errors.New("DERO wallet does not match the relay inbox")
	}
	rows, err := src.GetTransfers(ctx, dero.GetTransfersParams{In: !outgoing, Out: outgoing})
	if err != nil {
		return err
	}
	var found *dero.Entry
	for i := range rows {
		entry := &rows[i]
		if entry.TXID != tx {
			continue
		}
		if found != nil {
			return errors.New("ambiguous DERO transaction")
		}
		found = entry
	}
	if found == nil || found.Incoming == outgoing || found.Amount != 1 || found.Sender != sender || found.TopoHeight <= 0 {
		return errors.New("no unique one-atomic DERO delivery matching direction and sender")
	}
	if outgoing && found.Destination != inbox {
		return errors.New("outgoing DERO destination does not match the relay inbox")
	}
	height, err := src.GetHeight(ctx)
	if err != nil {
		return err
	}
	// Pilot policy: wait for six subsequent wallet topoheights.
	if height < uint64(found.TopoHeight)+6 {
		return errors.New("waiting for six more DERO topoheights after delivery")
	}
	wire, err := routeDeroPayload(*found)
	if err != nil {
		return err
	}
	payload, ptr, err := ratchetwire.TranscodePointer(ratchetwire.DeroChainCodec{}, ratchetwire.JSONCodec{}, wire, time.Now())
	if err != nil {
		return err
	}
	dst := evm.NewBackend(rpc, "evm", from)
	mailbox := evm.DefaultMailboxContract(8453)
	id, err := dst.ChainID(ctx)
	if err != nil {
		return err
	}
	if !id.IsUint64() || id.Uint64() != 8453 || mailbox == "" {
		return errors.New("route requires Base mainnet")
	}
	code, err := dst.GetCode(ctx, mailbox)
	if err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("no code at the registered Base mailbox")
	}
	dst.SetMailbox(mailbox)
	fmt.Fprintf(w, "DERO %s -> Base %s via %s, gas payer %s, 0 ETH plus gas, expires %s\n", tx, to, mailbox, from, ptr.Deadline().UTC().Format(time.RFC3339))
	if !submit {
		fmt.Fprintln(w, "Preview only. No Base transaction requested.")
		return nil
	}
	return postRoute(ctx, dst, journal, to, payload, ptr, w)
}
