// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"strings"
	"testing"
)

// unsafeLogRune reports the first rune of s that must not reach a log line:
// C0 and C1 controls, DEL, U+2028/2029 and the bidirectional controls.
func unsafeLogRune(s string) (rune, bool) {
	for _, r := range s {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f,
			r == 0x2028, r == 0x2029,
			r >= 0x200e && r <= 0x200f,
			r >= 0x202a && r <= 0x202e,
			r >= 0x2066 && r <= 0x2069:
			return r, true
		}
	}
	return 0, false
}

func TestUnsafeLogRune(t *testing.T) {
	for _, r := range []rune{0x01, 0x7f, 0x85, 0x9f, 0x2028, 0x2029, 0x200f, 0x202e, 0x2066} {
		if _, bad := unsafeLogRune("a" + string(r)); !bad {
			t.Errorf("%U not flagged", r)
		}
	}
	if _, bad := unsafeLogRune("plain é text"); bad {
		t.Error("plain text flagged")
	}
}

func TestErrorsEchoBoundedTokenText(t *testing.T) {
	long := strings.Repeat("a", 50000)
	for name, header := range map[string]string{
		"duplicate":  `{"` + long + `":1,"` + long + `":2}`,
		"case":       `{"` + strings.Repeat("x", 50000) + `":1,"typ":"a","TYP":"b"}`,
		"crit item":  `{"alg":"RS256","crit":[` + `1` + strings.Repeat("0", 50000) + `]}`,
		"crit twice": `{"crit":["` + long + `","` + long + `"]}`,
		"crit name":  `{"crit":["` + long + `"]}`,
	} {
		err := checkHeaderNames([]byte(header))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(err.Error()) > 1024 {
			t.Errorf("%s: a %d-byte header gave a %d-byte error", name, len(header), len(err.Error()))
		}
	}
}

func TestClipKeepsRunesWhole(t *testing.T) {
	s := strings.Repeat("é", 100) // 2 bytes each, cut falls inside a rune for odd limits
	out := clip(s)
	if !strings.Contains(out, "(200 bytes)") {
		t.Errorf("clip = %q, want the length", out)
	}
	if strings.ContainsRune(out, 0xfffd) || strings.Contains(out, `\x`) {
		t.Errorf("clip cut a rune: %q", out)
	}
	if got := clip("abc"); got != `"abc"` {
		t.Errorf("clip(abc) = %s", got)
	}
	// Both sides of the bound: maxEcho bytes are echoed whole, one more is cut.
	at := strings.Repeat("b", maxEcho)
	if got := clip(at); got != `"`+at+`"` {
		t.Errorf("clip of %d bytes = %s, want it whole", maxEcho, got)
	}
	over := at + "b"
	if got, want := clip(over), `"`+at+`"...(65 bytes)`; got != want {
		t.Errorf("clip of %d bytes = %s, want %s", len(over), got, want)
	}
}

func TestB64FalseWithoutCritIsRefused(t *testing.T) {
	err := checkHeaderNames([]byte(`{"alg":"RS256","b64":false}`))
	if err == nil || !strings.Contains(err.Error(), "RFC 7797") {
		t.Fatalf("b64:false without crit: %v", err)
	}
	if err := checkHeaderNames([]byte(`{"alg":"RS256","b64":true}`)); err != nil {
		t.Errorf("b64:true refused: %v", err)
	}
}
