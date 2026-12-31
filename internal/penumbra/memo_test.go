package penumbra

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/liqdmetal/spore/internal/ratchet"
	wire "github.com/liqdmetal/spore/internal/ratchetwire"
	"github.com/liqdmetal/spore/internal/secure"
	"github.com/liqdmetal/spore/internal/store"
)

func TestMemo(t *testing.T) {
	for _, v := range []byte{1, 2} {
		p := wire.PointerPayload{Version: v, BurnDeadline: 100}
		b := p.MarshalBinary()
		text, err := EncodeMemo(b)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeMemo(text)
		if err != nil || !bytes.Equal(got, b) {
			t.Fatal("pointer mismatch")
		}
		for _, bad := range []string{"", text[1:], text + "=", text + "\n", text[:12] + "!" + text[13:]} {
			if _, err := DecodeMemo(bad); err == nil {
				t.Fatal("accepted bad memo")
			}
		}
	}
}

// The default test only loops back the text. A trusted lab bridge can
// optionally pass the memo through two independent local wallets.
func TestEncryptedDelivery(t *testing.T) {
	key := func() []byte { b := make([]byte, 32); rand.Read(b); return b }
	a, b, spk := key(), key(), key()
	var opk [32]byte
	rand.Read(opk[:])
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := ratchet.BuildBundle(b, spk, 7, &opk, 9)
	check(err)
	pin, err := secure.SigPubOf(b)
	check(err)
	sender, err := secure.PubKeyOf(a)
	check(err)
	st := store.NewMemStore()
	deadline := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	message := key()
	_, payload, err := wire.NewEndpoint(st).SendFirst(a, bundle, pin, message, deadline)
	check(err)
	memo, err := EncodeMemo(payload)
	check(err)
	if path := os.Getenv("SPORE_PENUMBRA_LAB_BRIDGE"); path != "" {
		cmd := exec.Command(path)
		cmd.Stdin = bytes.NewBufferString(memo)
		out, err := cmd.Output()
		check(err)
		memo = string(out)
	}
	data, err := DecodeMemo(memo)
	check(err)
	p, err := wire.ParsePointerPayload(data)
	check(err)
	frame, err := wire.FetchFrame(st, p.Pointer(), time.Now())
	check(err)
	hs, err := frame.HandshakeMessage()
	check(err)
	if !bytes.Equal(hs.IKPub[:], sender) {
		t.Fatal("unrecognized identity")
	}
	raw, err := frame.MarshalBinary()
	check(err)
	plain, err := wire.NewEndpoint(st).ReceiveFirst(b, spk, &opk, frame, raw)
	check(err)
	if !bytes.Equal(plain, message) {
		t.Fatal("delivery mismatch")
	}
	if _, err := wire.FetchFrame(st, p.Pointer(), deadline); !errors.Is(err, wire.ErrExpired) {
		t.Fatal("expired frame accepted", err)
	}
}
