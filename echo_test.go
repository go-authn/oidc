// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A token's kid is refused before any signature check, so the refusal must not
// repeat all of it: neither when the key set is fetched again nor when it was
// asked too recently to be.
func TestAKidEchoIsBounded(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "k1", "n": b64u(string(key.N.Bytes())), "e": b64u(string(big.NewInt(int64(key.E)).Bytes())),
	}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(jwks) }))
	defer srv.Close()

	for _, throttled := range []bool{false, true} {
		v, err := New(context.Background(), Config{Issuer: srv.URL, Audience: "app", JWKSURL: srv.URL + "/jwks"})
		if err != nil {
			t.Fatal(err)
		}
		if throttled { // a first unknown kid moves the last-asked time to now
			v.Verify(context.Background(), b64u(`{"alg":"RS256","kid":"zz"}`)+".e30.c2ln")
		}
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": strings.Repeat("a", 40000)})
		_, err = v.Verify(context.Background(), b64u(string(hdr))+".e30.c2ln")
		if err == nil {
			t.Fatal("accepted")
		}
		if len(err.Error()) > 1024 || !strings.Contains(err.Error(), "(40000 bytes)") {
			t.Errorf("throttled=%v: a 40000-byte kid gave a %d-byte error", throttled, len(err.Error()))
		}
	}
}

// The final crit refusal lists a few names and counts the rest.
func TestACritListEchoIsBounded(t *testing.T) {
	var names []string
	for i := 0; i < 5000; i++ {
		names = append(names, `"n`+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26)+`"`)
	}
	err := checkHeaderNames([]byte(`{"alg":"RS256","crit":[` + strings.Join(names, ",") + `]}`))
	if err == nil || len(err.Error()) > 1024 {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "more") {
		t.Errorf("the rest is not counted: %v", err)
	}
	if err := checkHeaderNames([]byte(`{"crit":["a","b"]}`)); err == nil || strings.Contains(err.Error(), "more") {
		t.Errorf("two names are all listed: %v", err)
	}
}

func TestClipListBothSidesOfItsBound(t *testing.T) {
	four := []string{"a", "b", "c", "d"}
	if got := clipList(four); got != `"a", "b", "c", "d"` {
		t.Errorf("four items = %s", got)
	}
	if got, want := clipList(append(four, "e", "f")), `"a", "b", "c", "d", and 2 more`; got != want {
		t.Errorf("six items = %s, want %s", got, want)
	}
	if got := clipList(nil); got != "" {
		t.Errorf("none = %q", got)
	}
}

// An audience claim is token text too, and raw control characters in it reach
// a log.
func TestAnAudienceEchoIsBoundedAndQuoted(t *testing.T) {
	aud := []string{"a\nb\u001b[31m", strings.Repeat("z", 50000)}
	got := clipList(aud)
	if len(got) > 1024 {
		t.Errorf("%d bytes", len(got))
	}
	if r, bad := unsafeLogRune(got); bad {
		t.Errorf("unsafe rune %U in %q", r, got)
	}
}
