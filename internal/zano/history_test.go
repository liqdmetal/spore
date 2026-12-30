package zano

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/liqdmetal/spore/internal/ratchetwire"
)

func TestWalletHistoryV3(t *testing.T) {
	for _, v := range []byte{ratchetwire.PointerV1, ratchetwire.PointerV2} {
		p := (ratchetwire.PointerPayload{Version: v, BurnDeadline: 123}).MarshalBinary()
		comment, err := EncodeComment(p)
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Repeat("ab", 32)
		row := func(height int, comment string, income ...bool) map[string]any {
			parts := []any{}
			for _, in := range income {
				parts = append(parts, map[string]any{"is_income": in, "amount": 1})
			}
			return map[string]any{"tx_hash": id, "height": height, "comment": comment, "remote_addresses": []string{"untrusted"}, "subtransfers_by_pid": []any{map[string]any{"subtransfers": parts}}}
		}
		badID := row(7, comment, true)
		badID["tx_hash"] = "bad"
		service := row(7, comment, true)
		service["is_service"] = true
		mining := row(7, comment, true)
		mining["is_mining"] = true
		data, err := json.Marshal(map[string]any{"transfers": []any{badID, service, mining, row(0, comment, true), row(6, comment, true), row(7, comment, false), row(7, comment, true, false), row(7, comment), row(7, "ordinary", true), row(7, comment+"\n", true), row(7, commentPrefix+"AA", true), row(7, comment, true)}})
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeHistoryPage(data, 7)
		if err != nil || len(out) != 1 || !bytes.Equal(out[0].Payload, p) || out[0].Sender != "" || out[0].ScanHeight != 7 || out[0].TxID != id {
			t.Fatalf("decoded %v, %v", out, err)
		}
	}
}
func TestRejectNonHistory(t *testing.T) {
	for _, raw := range []string{"null", "{}", `{"error":{"code":-1}}`, strings.Repeat(" ", 1<<20+1)} {
		if _, err := DecodeHistoryPage([]byte(raw), 0); err == nil {
			t.Fatal("accepted invalid history")
		}
	}
}
