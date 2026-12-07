// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"context"
	"strings"
	"testing"
)

// ⛔ RFC 7515 4.1.11: "crit" lists extensions that MUST be understood and
// processed, and a recipient that does not understand one MUST treat the JWS as
// invalid. This verifier implements no extension (RFC 7797 "b64" included), so
// every "crit" is refused, each for the reason that names it.
func TestACritHeaderIsRefused(t *testing.T) {
	token := func(header string) string { return b64u(header) + "." + b64u(`{"sub":"x"}`) + ".c2ln" }
	for _, tc := range []struct{ header, why string }{
		{`{"alg":"RS256","crit":["exp"],"exp":1}`, "understands no extension"},
		{`{"alg":"RS256","crit":["b64"],"b64":false}`, "understands no extension"}, // RFC 7797: an extension
		{`{"alg":"RS256","crit":["alg"]}`, "defines"},
		{`{"alg":"RS256","crit":[]}`, "empty"},
		{`{"alg":"RS256","crit":null}`, "not an array"},
		{`{"alg":"RS256","crit":"exp"}`, "not an array"},
		{`{"alg":"RS256","crit":{"exp":1}}`, "not an array"},
		{`{"alg":"RS256","crit":[1]}`, "not a parameter name"},
		{`{"alg":"RS256","crit":[""]}`, "not a parameter name"},
		{`{"alg":"RS256","crit":["x","x"]}`, "twice"},
		{`{"alg":"RS256","crit":["x"]}`, "understands no extension"},
	} {
		_, _, _, _, err := split(token(tc.header))
		if err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("header %s: err = %v, want a refusal containing %q", tc.header, err, tc.why)
		}
	}
	// The message goes to a log: what the token holds is quoted, never raw.
	for _, header := range []string{
		"{\"alg\":\"RS256\",\"crit\":[\"a\\nb\\u001b[31m\"]}",
		"{\"alg\":\"RS256\",\"crit\":[[\"a\\nb\"]]}",
		"{\"alg\":\"RS256\",\"crit\":[1,\"\\n\"]}",
	} {
		_, _, _, _, err := split(token(header))
		if err == nil || strings.ContainsAny(err.Error(), "\n\x1b") {
			t.Errorf("header %s: err = %q, want a refusal with no raw control character", header, err)
		}
	}
	// ... and a header without one still passes.
	if _, _, _, _, err := split(token(`{"alg":"RS256","kid":"k"}`)); err != nil {
		t.Errorf("a header without crit: %v", err)
	}
}

// ⛔ RFC 7519 4: Claim Names within a JWT Claims Set MUST be unique, and a
// parser either rejects a duplicate or keeps the lexically last one.
// encoding/json keeps the last, so {"aud":"other","aud":"mine"} read as mine
// where a first-wins parser (a gateway in front) read "other". Case is
// significant for a claim name, so only an exact repeat, after unescaping, is
// refused.
func TestADuplicateClaimNameIsRefused(t *testing.T) {
	for payload, want := range map[string]bool{
		`{"iss":"a","sub":"x"}`:                true,
		`{"iss":"a","ISS":"b"}`:                true, // another name: claims are case-sensitive
		`{"iss":"a","iss":"b"}`:                false,
		`{"iss":"a","iss":"a"}`:                false,
		"{\"iss\":\"a\",\"i\\u0073s\":\"b\"}":  false, // the same name, escaped
		`{"a":{"x":1,"x":2}}`:                  true,  // nested: not a claim name of the set
		`{"iss":"a"} {"iss":"b"}`:              false, // trailing data
		`[]`:                                   false,
		`"iss"`:                                false,
		`null`:                                 false,
		`{"iss":"a",`:                          false,
		`{}`:                                   true,
		`{"exp":4102444800,"aud":"x","exp":1}`: false,
		`{"groups":["a"],"groups":["a","admin"]}`: false,
	} {
		if err := checkClaimNames([]byte(payload)); (err == nil) != want {
			t.Errorf("payload %s: err = %v, want accepted = %v", payload, err, want)
		}
	}
	// PeekIssuer does not route on a duplicated iss.
	dup := b64u(`{"alg":"RS256"}`) + "." + b64u(`{"iss":"https://login.example.test","iss":"https://evil.test"}`) + ".c2ln"
	if iss, ok := PeekIssuer(dup); ok {
		t.Errorf("PeekIssuer routed on a duplicated iss: %q", iss)
	}
}

// ⛔ RFC 7515 5.2 step 2 takes the JWS Compact Serialization apart at its
// periods and base64url-decodes each part; whitespace is not in the alphabet
// (RFC 7515 2 "Base64url Encoding"), so a token with a space, a tab or a line
// break around it is not a token. It used to be trimmed: a token that a
// strict parser in front of this one refused was accepted here.
func TestAWrappedTokenIsRefused(t *testing.T) {
	v := &Verifier{cfg: Config{Issuer: "https://login.example.test", Audience: "a"}}
	tok := b64u(`{"alg":"RS256"}`) + "." + b64u(`{"sub":"x"}`) + ".c2ln"
	if _, _, _, _, err := split(tok); err != nil {
		t.Fatalf("the bare token: %v", err)
	}
	for _, wrap := range []string{" ", "\t", "\r\n", "\n", " \t"} {
		for name, raw := range map[string]string{"leading": wrap + tok, "trailing": tok + wrap, "both": wrap + tok + wrap} {
			if _, err := v.Verify(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "not base64url") {
				t.Errorf("%s %q: err = %v, want a base64url refusal", name, wrap, err)
			}
			if _, _, _, _, err := split(raw); err == nil {
				t.Errorf("split accepted %s %q", name, wrap)
			}
		}
	}
}
