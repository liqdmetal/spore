package ratchetwire

import (
	"bytes"
	"testing"
	"time"
)

func TestBaseDeroEncryptedRoute(t *testing.T) {
	st := newAdversarialBodyStore()
	bundle, aliceID, bobID, opk := adversarialFixture(t)
	now := time.Now()
	alice, bob := NewEndpoint(st), NewEndpoint(st)
	_, raw, err := alice.SendFirst(aliceID, bundle, mustSig(t, bobID), []byte("private hello"), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePointerPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	base, err := (JSONCodec{}).EncodePointer(p)
	if err != nil {
		t.Fatal(err)
	}
	out, ptr, err := TranscodePointer(JSONCodec{}, DeroChainCodec{}, base, now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("private hello")) {
		t.Fatal("plaintext crossed relay")
	}
	decoded, ok := (DeroChainCodec{}).DecodePointer(out)
	if !ok || decoded.Pointer() != ptr {
		t.Fatal("DERO decode mismatch")
	}
	frame, err := FetchFrame(st, decoded.Pointer(), now)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := bob.ReceiveFirst(bobID, filled(3), opk, frame, mustBody(t, st, ptr))
	if err != nil || string(plain) != "private hello" {
		t.Fatalf("receive: %v", err)
	}
	if _, _, err := TranscodePointer(JSONCodec{}, DeroChainCodec{}, base, ptr.Deadline()); err == nil {
		t.Fatal("expired accepted")
	}
	for _, bad := range [][]byte{[]byte("native"), append(base, ' ')} {
		if _, _, err := TranscodePointer(JSONCodec{}, DeroChainCodec{}, bad, now); err == nil {
			t.Fatal("noncanonical accepted")
		}
	}
}
