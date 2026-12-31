package evm

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/liqdmetal/spore/internal/chain"
)

// BaseDelivery reads one direct delivery, never a range of user-controlled logs.
// Require the same live pointer at finalized and latest on the configured RPC.
func BaseDelivery(ctx context.Context, rpc, tx, sender, inbox string) (chain.Incoming, error) {
	var zero chain.Incoming
	sender, err := ValidateAddress(sender)
	if err != nil {
		return zero, err
	}
	inbox, err = ValidateAddress(inbox)
	if err != nil {
		return zero, err
	}
	tx = strings.ToLower(tx)
	if raw, err := hex.DecodeString(strings.TrimPrefix(tx, "0x")); err != nil || len(raw) != 32 || len(tx) != 66 {
		return zero, errors.New("expected Base transaction hash")
	}
	b := NewBackend(rpc, "evm", inbox)
	b.SetMailbox(DefaultMailboxContract(8453))
	id, err := b.ChainID(ctx)
	if err != nil {
		return zero, err
	}
	if !id.IsUint64() || id.Uint64() != 8453 || b.mailbox == "" {
		return zero, errors.New("route requires Base mainnet")
	}
	var receipt struct {
		TransactionHash, From, To, Status, BlockNumber string
		Logs                                           []struct {
			ethLog
			Removed bool
		}
	}
	if err := b.call(ctx, "eth_getTransactionReceipt", []string{tx}, &receipt); err != nil {
		return zero, err
	}
	if receipt.Status != "0x1" || !strings.EqualFold(receipt.TransactionHash, tx) ||
		!strings.EqualFold(receipt.From, sender) || !strings.EqualFold(receipt.To, b.mailbox) ||
		len(receipt.Logs) != 1 {
		return zero, errors.New("expected one confirmed direct mailbox delivery from configured sender")
	}
	log := receipt.Logs[0]
	l := &log.ethLog
	from, seq, height, ok := decodeInboxLog(l)
	toWord, _ := padAddr20(inbox)
	fromWord, _ := padAddr20(sender)
	heightHex := "0x" + strconv.FormatUint(height, 16)
	if !ok || log.Removed || !strings.EqualFold(l.Address, b.mailbox) ||
		!strings.EqualFold(l.TransactionHash, tx) || from != sender || height == 0 ||
		heightHex != receipt.BlockNumber || heightHex != l.BlockNumber ||
		!strings.EqualFold(l.Topics[1], addrTopicToHex(toWord)) ||
		!strings.EqualFold(l.Topics[2], addrTopicToHex(fromWord)) ||
		!strings.EqualFold(l.Topics[3], fmt.Sprintf("0x%064x", seq)) {
		return zero, errors.New("Base Inbox event does not match configured route")
	}
	data, err := encodeRead(inbox, seq)
	if err != nil {
		return zero, err
	}
	call := map[string]string{"from": inbox, "to": b.mailbox, "data": data}
	var payload []byte
	for _, tag := range []string{"finalized", "latest"} {
		var result string
		if err := b.call(ctx, "eth_call", []any{call, tag}, &result); err != nil {
			return zero, err
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(result, "0x"))
		blockWord := uintWord(height)
		if err != nil || len(raw) < 128 || !bytes.Equal(raw[:32], fromWord[:]) || !bytes.Equal(raw[32:64], blockWord[:]) {
			return zero, fmt.Errorf("Base slot missing or invalid at %s", tag)
		}
		body, err := decodeReadResult(raw)
		if err != nil || len(body) == 0 || !strings.EqualFold(l.Data, bytes32ToHex(keccak32(string(body)))) {
			return zero, fmt.Errorf("Base slot empty or commitment mismatch at %s", tag)
		}
		payload = body
	}
	return chain.Incoming{TxID: tx, Sender: sender, BurnKey: strconv.FormatUint(seq, 10), TopoHeight: int64(height), Payload: payload}, nil
}
