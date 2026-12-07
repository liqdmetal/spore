package lora

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

// Cross-implementation wire-format guard (with aurora's
// test_aurora_lora_crossimpl.py): the vectors in testdata were minted
// by the Spore carrier itself (EncodePointer) and are validated here by
// ParsePointer/validPointer, so any future format change on the Go side
// breaks this test instead of silently breaking the Python shim's
// minted pointers at runtime.
func TestCrossImplPointerVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/pointer_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Vectors []struct {
			Pointer  string `json:"pointer"`
			Deadline uint64 `json:"deadline"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors committed")
	}
	for i, v := range file.Vectors {
		p, err := ParsePointer(v.Pointer)
		if err != nil {
			t.Fatalf("vector %d: ParsePointer: %v", i, err)
		}
		if !validPointer(p) {
			t.Fatalf("vector %d: validPointer false", i)
		}
		if got := binary.LittleEndian.Uint64(p[deadlineOffset:]); got != v.Deadline {
			t.Fatalf("vector %d: deadline = %d, want %d", i, got, v.Deadline)
		}
		enc, err := EncodePointer(p)
		if err != nil || enc != v.Pointer {
			t.Fatalf("vector %d: re-encode = %q, want canonical %q (%v)", i, enc, v.Pointer, err)
		}
	}
}
