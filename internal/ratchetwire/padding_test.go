package ratchetwire

import (
	"bytes"
	"testing"
)

func TestPadPlaintextBuckets(t *testing.T) {
	cases := []struct{ n, want int }{
		{0, 256}, {1, 256}, {251, 256}, {252, 256}, {253, 512},
		{508, 512}, {509, 768}, {1500, 1536},
	}
	for _, c := range cases {
		framed, err := padPlaintext(make([]byte, c.n))
		if err != nil {
			t.Fatalf("pad %d: %v", c.n, err)
		}
		if len(framed) != c.want || len(framed)%PadBucket != 0 {
			t.Fatalf("pad %d: got %d bytes, want %d", c.n, len(framed), c.want)
		}
	}
}

func TestPadRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 100, 252, 253, 508, 509, 4000} {
		payload := bytes.Repeat([]byte{0xA5}, n)
		framed, err := padPlaintext(payload)
		if err != nil {
			t.Fatalf("pad %d: %v", n, err)
		}
		got, err := unpadPlaintext(framed)
		if err != nil {
			t.Fatalf("unpad %d: %v", n, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("round trip %d: payload mismatch", n)
		}
	}
}

func TestUnpadRejectsMalformedPrefix(t *testing.T) {
	framed, err := padPlaintext([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	// Claim more bytes than the frame holds.
	framed[0], framed[1], framed[2], framed[3] = 0xFF, 0xFF, 0xFF, 0x7F
	if _, err := unpadPlaintext(framed); err == nil {
		t.Fatal("oversized length prefix accepted")
	}
	if _, err := unpadPlaintext(make([]byte, 100)); err == nil {
		t.Fatal("non-bucket length accepted")
	}
	if _, err := unpadPlaintext(nil); err == nil {
		t.Fatal("empty frame accepted")
	}
}
