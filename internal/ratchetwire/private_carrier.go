package ratchetwire

import "fmt"

// PrivateCarrier is the lab Aleo record and Aztec event input, before field packing.
// Both versions occupy the same space. V1 has a zero-filled locator slot.
type PrivateCarrier [pointerV2Len]byte

func (p PointerPayload) PrivateCarrier() (PrivateCarrier, error) {
	var data PrivateCarrier
	wire := p.MarshalBinary()
	if _, err := ParsePointerPayload(wire); err != nil {
		return data, err
	}
	copy(data[:], wire)
	return data, nil
}

func (data PrivateCarrier) PointerPayload() (PointerPayload, error) {
	if data[0] == PointerV1 {
		if [32]byte(data[pointerV1Len:]) != ([32]byte{}) {
			return PointerPayload{}, fmt.Errorf("ratchetwire: nonzero v1 carrier padding")
		}
		return ParsePointerPayload(data[:pointerV1Len])
	}
	return ParsePointerPayload(data[:])
}

// AztecFields packs 27, 27, 27 and 25 bytes as big-endian field elements.
func (data PrivateCarrier) AztecFields() [4][32]byte {
	var fields [4][32]byte
	for i := range fields {
		chunk := data[i*27 : min((i+1)*27, len(data))]
		copy(fields[i][32-len(chunk):], chunk)
	}
	return fields
}

func ParseAztecFields(fields [4][32]byte) (PointerPayload, error) {
	var data PrivateCarrier
	for i, field := range fields {
		chunk := data[i*27 : min((i+1)*27, len(data))]
		copy(chunk, field[32-len(chunk):])
	}
	if data.AztecFields() != fields {
		return PointerPayload{}, fmt.Errorf("ratchetwire: oversized carrier field")
	}
	return data.PointerPayload()
}
