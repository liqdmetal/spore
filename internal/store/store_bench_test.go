package store

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

// benchCID derives a distinct content address per iteration.
func benchCID(i int) [32]byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(i))
	return sha256.Sum256(b[:])
}

var benchBody = make([]byte, 256)

func BenchmarkMemStorePut(b *testing.B) {
	s := NewMemStore()
	deadline := time.Now().Add(time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.Put(benchCID(i), benchBody, deadline); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMemStoreReap(b *testing.B) {
	s := NewMemStore()
	live := time.Now().Add(time.Hour)
	for i := 0; i < 10000; i++ {
		_ = s.Put(benchCID(i), benchBody, live)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Reap(time.Now())
	}
}

func BenchmarkDiskStorePut(b *testing.B) {
	s, err := NewDiskStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	deadline := time.Now().Add(time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.Put(benchCID(i), benchBody, deadline); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDiskStoreGet(b *testing.B) {
	s, err := NewDiskStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	cid := benchCID(1)
	if err := s.Put(cid, benchBody, time.Now().Add(time.Hour)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Get(cid); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDiskStoreReap(b *testing.B) {
	s, err := NewDiskStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	live := time.Now().Add(time.Hour)
	for i := 0; i < 1000; i++ {
		if err := s.Put(benchCID(i), benchBody, live); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Reap(time.Now())
	}
}
