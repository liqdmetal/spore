package ratchetwire

import (
	"bytes"
	"testing"
)

func TestShieldedNoteMemo(t *testing.T) {
	for _, v := range []byte{PointerV1, PointerV2} {
		p := (PointerPayload{Version: v, BurnDeadline: 1}).MarshalBinary()
		frame, err := EncodeNoteMemo(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(frame, append(append([]byte("\xffSPORE"), byte(len(p))), p...)) {
			t.Fatal("wire format changed")
		}
		raw := make([]byte, 512)
		copy(raw, frame)
		got, ok := DecodeNoteMemo(raw)
		if !ok || !bytes.Equal(got, p) {
			t.Fatal("lost binary suffix")
		}
		if _, ok := DecodeNoteMemo(frame); ok {
			t.Fatal("accepted truncated memo")
		}
		for _, i := range []int{0, 6, 7, 511} {
			raw[i] ^= 1
			if _, ok := DecodeNoteMemo(raw); ok {
				t.Fatalf("accepted corruption at %d", i)
			}
			raw[i] ^= 1
		}
	}
}
