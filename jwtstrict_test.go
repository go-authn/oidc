// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// ⛔ RFC 7515 4: the Header Parameter names within the JOSE Header MUST be
// unique, and a parser either rejects a duplicate or keeps the lexically last
// one. encoding/json does the second AND folds case, so {"typ":"JWT",
// "TYP":"at+jwt"} read as at+jwt: the header this verifier checked was not the
// one another parser (the one that routes the token) would read. Both are now
// refused outright.
func TestAHeaderWithADuplicateOrCaseVariantNameIsRefused(t *testing.T) {
	token := func(header string) string { return b64u(header) + "." + b64u(`{"sub":"x"}`) + ".c2ln" }

	for header, want := range map[string]bool{
		`{"alg":"RS256","typ":"JWT","kid":"k"}`:                        true,
		`{"alg":"RS256","x-typ":"a","X-Typ":"b"}`:                      true,  // unknown names: only exact duplicates matter
		`{"alg":"RS256","Foo":1,"Foo":2}`:                              false, // ... and those are refused
		`{"alg":"RS256","Foo":1,"foo":2}`:                              true,  // not a known name: left to the application
		`{"alg":"RS256","typ":"JWT","typ":"at+jwt"}`:                   false,
		"{\"alg\":\"RS256\",\"typ\":\"JWT\",\"t\\u0079p\":\"at+jwt\"}": false, // the same name, escaped
		`{"alg":"RS256","typ":"JWT","TYP":"at+jwt"}`:                   false,
		`{"alg":"RS256","Typ":"at+jwt"}`:                               false,
		`{"ALG":"none","alg":"RS256"}`:                                 false,
		`{"alg":"RS256","Kid":"k"}`:                                    false,
		`{"alg":"RS256","KID":"k","kid":"k"}`:                          false,
		`{"alg":"RS256","X5T#S256":"a"}`:                               false,
		`{"alg":"RS256","jwk":{"a":1,"a":2}}`:                          true, // a nested object is not the header
		`{"alg":"RS256","crit":["b64"],"CRIT":[]}`:                     false,
		`{"alg":"RS256"} {"alg":"none"}`:                               false, // trailing data
		`[]`:                                                           false,
		`"alg"`:                                                        false,
	} {
		_, _, _, _, err := split(token(header))
		if (err == nil) != want {
			t.Errorf("header %s: err = %v, want accepted = %v", header, err, want)
		}
	}
	// Verify says so before it looks at the signature, so the refusal is the
	// header's and not a signature mismatch in disguise.
	v := &Verifier{cfg: Config{Issuer: "https://login.example.test", Audience: "a"}}
	_, err := v.Verify(context.Background(), token(`{"alg":"RS256","typ":"JWT","typ":"at+jwt"}`))
	if err == nil || !strings.Contains(err.Error(), "header") {
		t.Errorf("Verify: %v, want a refusal naming the header", err)
	}
}

// ⛔ RFC 7519 2: a NumericDate is a JSON NUMBER. null is not one, and
// json.Unmarshal(null, &float64) succeeds and leaves 0, which read as the
// epoch: {"nbf":null} was a token valid since 1970, {"iat":null} issued then.
func TestANullNumericDateIsRefused(t *testing.T) {
	v := &Verifier{cfg: Config{Issuer: "https://login.example.test", Audience: "fileshare"}}
	base := `"iss":"https://login.example.test","aud":"fileshare"`
	for payload, want := range map[string]bool{
		`{` + base + `,"exp":4102444800}`:                 true,
		`{` + base + `,"exp":4102444800,"nbf":null}`:      false,
		`{` + base + `,"exp":4102444800,"iat":null}`:      false,
		`{` + base + `,"exp":null}`:                       false,
		`{` + base + `,"exp":4102444800,"iat":1,"nbf":1}`: true,
		`{` + base + `,"exp":4102444800,"iat":"1"}`:       false,
		`{` + base + `,"exp":4102444800}`:                 true, // absent iat, nbf: fine
	} {
		var tok Token
		if err := json.Unmarshal([]byte(payload), &tok.claims); err != nil {
			t.Fatal(err)
		}
		if err := v.check(&tok); (err == nil) != want {
			t.Errorf("%s: %v, want accepted = %v", payload, err, want)
		}
	}
	var tok Token
	json.Unmarshal([]byte(`{"nbf":null,"iat":null,"exp":null}`), &tok.claims)
	for _, name := range []string{"nbf", "iat", "exp"} {
		if got, ok := tok.time(name); ok {
			t.Errorf("%s: null read as %v", name, got)
		}
	}
}

// ⛔ A NumericDate is held to what time.Time can hold, years 1 to 9999
// (-62135596800 .. 253402300799 seconds). Beyond it the claim is REFUSED, not
// clamped: clamping turned exp 1e308 into the year 9999 (a token that never
// expires) and made an out-of-range value indistinguishable from an in-range
// one. 1e400 is not a float64 at all and never decoded.
func TestANumericDateOutOfRangeIsRefused(t *testing.T) {
	for in, want := range map[string]bool{
		`253402300799`:        true,
		`253402300799.5`:      true, // still year 9999
		`253402300800`:        false,
		`-62135596800`:        true,
		`-62135596800.5`:      false,
		`-62135596801`:        false,
		`0`:                   true,
		`1e308`:               false,
		`-1e308`:              false,
		`1e400`:               false,
		`-1e400`:              false,
		`9223372036854775807`: false,
		`1e19`:                false,
		`"1"`:                 false,
		`true`:                false,
		`[]`:                  false,
	} {
		var tok Token
		tok.claims = map[string]json.RawMessage{"exp": json.RawMessage(in)}
		got, ok := tok.time("exp")
		if ok != want {
			t.Errorf("exp %s: ok = %v (%v), want %v", in, ok, got, want)
		}
		if ok && in == `253402300799` && got.UTC().Year() != 9999 {
			t.Errorf("exp %s read as %v", in, got)
		}
	}
}

// What the verifier says when an exp or nbf is there but is not a date.
func TestAnUnreadableExpiryIsNotAMissingOne(t *testing.T) {
	v := &Verifier{cfg: Config{Issuer: "https://login.example.test", Audience: "fileshare"}}
	var tok Token
	json.Unmarshal([]byte(`{"iss":"https://login.example.test","aud":"fileshare","exp":1e308}`), &tok.claims)
	err := v.check(&tok)
	if err == nil || !strings.Contains(err.Error(), "not a date") {
		t.Errorf("exp 1e308: %v, want a refusal saying it is not a date", err)
	}
	for in, want := range map[string]string{
		`{"iss":"https://login.example.test","aud":"fileshare"}`:                      "no expiry",
		`{"iss":"https://login.example.test","aud":"fileshare","exp":null}`:           "exp is not a date",
		`{"iss":"https://login.example.test","aud":"fileshare","exp":4e9,"iat":null}`: "iat is not a date",
	} {
		var tok Token
		if err := json.Unmarshal([]byte(in), &tok.claims); err != nil {
			t.Fatal(err)
		}
		err := v.check(&tok)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal containing %q", in, err, want)
		}
		if want == "no expiry" && strings.Contains(err.Error(), "not a date") {
			t.Errorf("absent exp reported as unreadable: %v", err)
		}
	}
}

// Malformed headers are refused with their own reasons, and one that is JSON
// but not the right shape is refused by the decoder after the name check.
func TestMalformedHeaders(t *testing.T) {
	for _, in := range []string{
		``, `[]`, `"x"`, `{`, `{"alg"`, `{"alg":`, `{"alg":}`, `{"alg":"RS256"`, `{"alg":"RS256"}}`,
		`{"alg":"RS256"} {}`, `{"alg":"RS256",}`,
	} {
		if err := checkHeaderNames([]byte(in)); err == nil {
			t.Errorf("checkHeaderNames(%q) = nil", in)
		}
	}
	// Each failure names where it happened, so a refusal is told from the
	// next one down.
	for in, want := range map[string]string{
		`{"alg":}`:                `the value of "alg"`,
		`{"alg":"RS256"`:          `the next parameter name`,
		`{"alg":"RS256"}}`:        `data after the JSON object`,
		`{"alg":"RS256"]`:         `the end of the object`,
		`{"alg":"RS256","alg":1}`: `occurs twice`,
	} {
		if err := checkHeaderNames([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("checkHeaderNames(%q) = %v, want it to say %q", in, err, want)
		}
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, h := range []string{`{"alg":5}`, `{"kid":[]}`, `{"typ":{}}`} {
		if _, _, _, _, err := split(enc(h) + "." + enc("{}") + "." + enc("x")); err == nil {
			t.Errorf("header %s accepted", h)
		}
	}
	if _, _, _, _, err := split(enc(`{"alg":"RS256"}`) + "." + enc("{}") + "." + enc("x")); err != nil {
		t.Errorf("a plain header: %v", err)
	}
}
