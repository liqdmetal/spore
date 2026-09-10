package dero

import "testing"

func TestValidateAddress(t *testing.T) {
	valid := "dero1qykyta6ntpd27nl0yq4xtzaf4ls6p5e9pqu0k2x4x3pqq5xavjsdxqgny8270"
	if got, err := ValidateAddress(valid); err != nil || got != valid {
		t.Fatalf("valid address: got %q err=%v", got, err)
	}
	for _, bad := range []string{
		"",
		"dero1abc",
		"deto1qykyta6ntpd27nl0yq4xtzaf4ls6p5e9pqu0k2x4x3pqq5xavjsdxqgfamjm8",
		"dero1qykyta6ntpd27nl0yq4xtzaf4ls6p5e9pqu0k2x4x3pqq5xavjsdxqgny827a",
	} {
		if _, err := ValidateAddress(bad); err == nil {
			t.Fatalf("accepted invalid address %q", bad)
		}
	}
}
