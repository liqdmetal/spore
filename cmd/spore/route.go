package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/dero"
	"github.com/liqdmetal/spore/internal/evm"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func routeDeroAddress(s string) (string, error) {
	addr, err := dero.ValidateAddress(s)
	if err != nil || !strings.HasPrefix(addr, "dero1") {
		return "", errors.New("expected a standard mainnet DERO address")
	}
	return addr, nil
}

func routeCommand(ctx context.Context, args []string, w io.Writer) error {
	fs := flag.NewFlagSet("route", flag.ContinueOnError)
	source := fs.String("base-rpc", "", "Base mainnet RPC (local signing proxy for DERO to Base submission)")
	baseTo := fs.String("base-to", "", "reverse route: destination Base address")
	from := fs.String("base-from", "", "reverse route: Base gas payer")
	deroInbox := fs.String("dero-inbox", "", "reverse route: expected DERO relay wallet address")
	deroSender := fs.String("dero-sender", "", "reverse route: expected DERO transfer sender")
	outgoing := fs.Bool("dero-outgoing", false, "verify the reverse route on the sender's own local wallet using outgoing history")
	sender := fs.String("base-sender", "", "expected Base sender")
	inbox := fs.String("base-inbox", "", "assigned relay inbox")
	tx := fs.String("tx", "", "one source transaction ID")
	to := fs.String("dero-to", "", "operator-approved DERO recipient")
	wallet := fs.String("wallet-rpc", "", "local DERO wallet RPC (SPORE_ROUTE_LOGIN for user:password)")
	journal := fs.String("journal", "", "persistent private relay directory, required to submit")
	submit := fs.Bool("submit", false, "pay destination postage (one atomic DERO plus fees or Base gas); default is read-only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *source == "" {
		return errors.New("use spore route -h for routing flags")
	}
	if *baseTo != "" || *from != "" || *deroInbox != "" || *deroSender != "" || *outgoing {
		if *to != "" || *sender != "" || *inbox != "" {
			return errors.New("cannot mix route directions")
		}
		return routeToBase(ctx, w, *source, *wallet, *tx, *deroSender, *deroInbox, *from, *baseTo, *journal, *submit, *outgoing)
	}
	recipient, err := routeDeroAddress(*to)
	if err != nil {
		return err
	}
	in, err := evm.BaseDelivery(ctx, *source, *tx, *sender, *inbox)
	if err != nil {
		return err
	}
	payload, ptr, err := ratchetwire.TranscodePointer(ratchetwire.JSONCodec{}, ratchetwire.DeroChainCodec{}, in.Payload, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Base %s slot %s -> DERO %s, expires %s\n", in.TxID, in.BurnKey, recipient, ptr.Deadline().UTC().Format(time.RFC3339))
	if !*submit {
		fmt.Fprintln(w, "Preview only. No DERO transfer requested.")
		return nil
	}
	if !localRouteRPC(*wallet) || *journal == "" {
		return errors.New("submit requires -journal and an HTTP loopback -wallet-rpc with port")
	}
	user, pass := parseLogin(os.Getenv("SPORE_ROUTE_LOGIN"))
	dst := dero.NewBackend(dero.NewClient(*wallet, user, pass))
	return postRoute(ctx, dst, *journal, recipient, payload, ptr, w)
}

func localRouteRPC(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.User == nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && u.Port() != ""
}

// Reserve by encrypted body before spending. Never retry an ambiguous wallet
// result, even after restart or if the same body appears in another Base tx.
func postRoute(ctx context.Context, dst chain.Chain, dir, to string, payload chain.Payload, ptr ratchetwire.Pointer, w io.Writer) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if ptr.Expired(time.Now()) {
		return errors.New("expired route pointer")
	}
	suffix, label, amount := "dero", "DERO", uint64(1)
	switch dst.Name() {
	case "dero":
	case "evm":
		suffix, label, amount = "base", "Base", 0
	default:
		return errors.New("unsupported route destination")
	}
	path := filepath.Join(dir, hex.EncodeToString(ptr.CID[:])+"."+suffix)
	if err := os.Mkdir(path, 0700); err != nil {
		if os.IsExist(err) {
			return errors.New("already attempted; check journal and wallet history before any further action")
		}
		return err
	}
	res, err := dst.PostPayload(ctx, to, payload, amount)
	if err != nil {
		return fmt.Errorf("attempt reserved; check wallet before retrying: %w", err)
	}
	if suffix == "base" {
		hash, err := hex.DecodeString(strings.TrimPrefix(res.TxID, "0x"))
		if err != nil || len(hash) != 32 || len(res.TxID) != 66 {
			return errors.New("attempt reserved; invalid Base submission hash, check wallet history")
		}
	}
	fmt.Fprintln(w, label+" wallet submitted", res.TxID)
	return os.WriteFile(filepath.Join(path, "txid"), []byte(res.TxID+"\n"), 0600)
}
