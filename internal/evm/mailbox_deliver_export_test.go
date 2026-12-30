package evm

import (
	"encoding/hex"
	"strings"
	"testing"
)

// DeliverCalldata is the exported seam browser-wallet sends use. It must stay
// byte-identical to encodeDeliver and refuse a malformed recipient.
func TestDeliverCalldataIsExportedEncodeDeliver(t *testing.T) {
	const to = "0x1111111111111111111111111111111111111111"
	payload := []byte(`{"v":1}`)
	got, err := DeliverCalldata(to, payload)
	if err != nil {
		t.Fatalf("DeliverCalldata: %v", err)
	}
	want, err := encodeDeliver(to, payload)
	if err != nil {
		t.Fatalf("encodeDeliver: %v", err)
	}
	if got != want {
		t.Fatalf("DeliverCalldata differs from encodeDeliver")
	}
	sel := sel4("deliver(address,bytes)")
	if !strings.HasPrefix(got, "0x"+hex.EncodeToString(sel[:])) {
		t.Fatalf("calldata does not start with the deliver selector: %.14s", got)
	}
	if _, err := DeliverCalldata("not-an-address", payload); err == nil {
		t.Fatalf("DeliverCalldata accepted a malformed recipient")
	}
}
