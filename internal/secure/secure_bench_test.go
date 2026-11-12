package secure

import (
	"crypto/rand"
	"testing"
)

func benchKeys(b *testing.B) (senderPriv, recipientPriv, recipientPub []byte) {
	b.Helper()
	senderPriv = make([]byte, 32)
	if _, err := rand.Read(senderPriv); err != nil {
		b.Fatal(err)
	}
	recipientPriv = make([]byte, 32)
	if _, err := rand.Read(recipientPriv); err != nil {
		b.Fatal(err)
	}
	recipientPub, err := PubKeyOf(recipientPriv)
	if err != nil {
		b.Fatal(err)
	}
	return senderPriv, recipientPriv, recipientPub
}

func BenchmarkEncrypt(b *testing.B) {
	senderPriv, _, recipientPub := benchKeys(b)
	msg := make([]byte, 256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(senderPriv, recipientPub, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	senderPriv, recipientPriv, recipientPub := benchKeys(b)
	env, err := Encrypt(senderPriv, recipientPub, make([]byte, 256))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Open(recipientPriv, env); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSigPubOf(b *testing.B) {
	senderPriv, _, _ := benchKeys(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SigPubOf(senderPriv); err != nil {
			b.Fatal(err)
		}
	}
}
