package ratchetwire

import "testing"

func TestPrivateCarrier(t *testing.T) {
	for _, v := range []byte{PointerV1, PointerV2} {
		p := PointerPayload{Version: v, BurnDeadline: 1}
		p.Route[24], p.Route[25] = 254, 128
		if v == PointerV2 {
			p.IrohHash[31] = 255
		}
		data, err := p.PrivateCarrier()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := data.PointerPayload(); err != nil || got != p {
			t.Fatal(got, err)
		}
		fields := data.AztecFields()
		if fields[0][5] != v || fields[0][31] != 254 || fields[1][5] != 128 || fields[2][17] != 1 || fields[3][31] != p.IrohHash[31] {
			t.Fatal(fields)
		}
		if got, err := ParseAztecFields(fields); err != nil || got != p {
			t.Fatal(got, err)
		}
		for i, j := range []int{4, 4, 4, 6} {
			bad := fields
			bad[i][j] = 1
			if _, err := ParseAztecFields(bad); err == nil {
				t.Fatal("oversized field", i)
			}
		}
		for _, i := range []int{0, 1, 66, 105} {
			bad := data
			bad[i] ^= 1
			if v == PointerV2 && i == 105 {
				continue
			}
			if _, err := bad.PointerPayload(); err == nil {
				t.Fatal("accepted malformed carrier", i)
			}
		}
	}
	if _, err := (PointerPayload{Version: PointerV1, BurnDeadline: 1, RouteOmitted: true}).PrivateCarrier(); err == nil {
		t.Fatal("accepted compact pointer")
	}
}
