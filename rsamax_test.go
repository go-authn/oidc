package oidc

import (
	"encoding/base64"
	"strings"
	"testing"
)

// ⛔ An RSA modulus above the maximum is refused when the key is parsed. The
// key set is capped at 1 MiB, which holds a ~6 Mbit modulus, and crypto/rsa
// spends seconds to minutes in bigmod.NewModulus on one (audit 2026-12-04:
// 1,048,576 bits = 18.9 s per Verify, uninterruptible). The test asserts the
// REFUSAL, never a duration; the modulus need not be a valid RSA modulus,
// because the refusal comes before any arithmetic on it.
func TestAnRSAModulusAboveTheMaximumIsRefused(t *testing.T) {
	modulus := func(bits int) string {
		n := []byte(strings.Repeat("\xff", bits/8)) // exactly `bits` bits, minimal form
		return base64.RawURLEncoding.EncodeToString(n)
	}
	for _, tc := range []struct {
		name string
		bits int
		ok   bool
	}{
		{"2048 bits", 2048, true},
		{"4096 bits", 4096, true},
		{"the maximum itself", MaxRSAModulusBits, true},
		{"one octet above the maximum", MaxRSAModulusBits + 8, false},
		{"16384 bits", 16384, false},
		{"32768 bits", 32768, false},
		{"1 Mbit", 1 << 20, false},
		{"about 5 Mbit, what the 1 MiB body cap allows", 5 << 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := jwk{Kty: "RSA", N: modulus(tc.bits), E: "AQAB"}
			key, err := j.parse()
			switch {
			case tc.ok && err != nil:
				t.Fatalf("a %d-bit key was refused: %v", tc.bits, err)
			case !tc.ok && err == nil:
				t.Fatalf("a %d-bit key was accepted", tc.bits)
			case !tc.ok && key != nil:
				t.Fatal("a refused key came back with a value")
			}
		})
	}
}

// ⛔ A set with more than MaxKeys keys is refused whole: a token without a kid
// is tried against every key, so the key count multiplies its cost.
func TestAKeySetAboveTheMaximumKeyCountIsRefused(t *testing.T) {
	n := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\xff", 256)))
	set := func(count int) string {
		keys := make([]string, count)
		for i := range keys {
			keys[i] = `{"kty":"RSA","n":"` + n + `","e":"AQAB"}`
		}
		return `{"keys":[` + strings.Join(keys, ",") + `]}`
	}
	if _, untyped, err := parseKeySet(strings.NewReader(set(MaxKeys))); err != nil || len(untyped) != MaxKeys {
		t.Fatalf("a set of exactly MaxKeys keys: %d keys, %v", len(untyped), err)
	}
	if _, _, err := parseKeySet(strings.NewReader(set(MaxKeys + 1))); err == nil {
		t.Fatal("a set of MaxKeys+1 keys was accepted")
	}
}
