// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// A Token is a verified token: what the issuer said about who is asking.
//
// Every method reads the claims that arrived. Nothing here re-checks anything
// -- a Token exists only because [Verifier.Verify] returned it -- and nothing
// here reaches the network.
type Token struct {
	claims map[string]json.RawMessage

	usernameClaim, groupsClaim string
}

// Subject is "sub": the issuer's own identifier for the person, stable across
// name changes and the only one that is promised to be.
func (t *Token) Subject() string { return t.str("sub") }

// Issuer is "iss".
func (t *Token) Issuer() string { return t.str("iss") }

// Email is "email", which a provider may or may not send and may or may not
// have verified -- see [Token.EmailVerified].
func (t *Token) Email() string { return t.str("email") }

// EmailVerified is "email_verified".
//
// ⛔ An unverified email is a string the person typed. Matching people by one
// lets somebody claim to be anybody whose address they know, at any provider
// that does not check.
func (t *Token) EmailVerified() bool { return t.boolean("email_verified") }

// Username is the name to call this person, from the configured claim.
//
// The default order is preferred_username, then email -- only when
// email_verified is true -- then sub. It is a fallback rather than a
// requirement because providers differ about which they send, and it ends at
// sub, which every token has and which is the one the issuer promises is
// stable (OIDC Core §5.7).
//
// ⛔ An email the issuer did not verify is skipped, not used: it is a string
// the person typed (OIDC Core §5.1), and a correctly signed token carrying
// somebody else's address would otherwise be admitted under that person's
// name. Before v0.2.0 an unverified email was used.
//
// A deployment that maps people by name should say which claim it means
// rather than take what arrives. A configured UsernameClaim is read as named,
// with no fallback and no email_verified check: naming "email" there is a
// decision about that issuer, and this does not second-guess it.
func (t *Token) Username() string {
	if t.usernameClaim != "" {
		return t.str(t.usernameClaim)
	}
	if v := t.str("preferred_username"); v != "" {
		return v
	}
	if v := t.Email(); v != "" && t.EmailVerified() {
		return v
	}
	return t.Subject()
}

// Groups is the groups claim, which providers spell differently and some do
// not send at all.
func (t *Token) Groups() []string {
	claim := t.groupsClaim
	if claim == "" {
		claim = "groups"
	}
	raw, ok := t.claims[claim]
	if !ok {
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	// Some providers send a single group as a string rather than a list of
	// one, and a server that read only lists would put that person in no
	// groups at all -- silently, which is the way access control goes wrong.
	var one string
	if err := json.Unmarshal(raw, &one); err == nil && one != "" {
		return []string{one}
	}
	return nil
}

// Audience is every "aud" in the token. It is a list in the specification and
// a string in most tokens, and both spellings mean the same thing.
func (t *Token) Audience() []string {
	raw, ok := t.claims["aud"]
	if !ok {
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}
	}
	return nil
}

// forAudience reports whether this token is addressed to us.
func (t *Token) forAudience(want string) bool {
	for _, aud := range t.Audience() {
		if aud == want {
			return true
		}
	}
	return false
}

// Expiry is "exp".
func (t *Token) Expiry() (time.Time, bool) { return t.time("exp") }

// NotBefore is "nbf", which many tokens do not carry.
func (t *Token) NotBefore() (time.Time, bool) { return t.time("nbf") }

// IssuedAt is "iat".
func (t *Token) IssuedAt() (time.Time, bool) { return t.time("iat") }

// Claim reads any other claim into v, which is how a deployment gets at
// something this package has no opinion about.
func (t *Token) Claim(name string, v any) error {
	raw, ok := t.claims[name]
	if !ok {
		return fmt.Errorf("oidc: the token has no %q claim", name)
	}
	return json.Unmarshal(raw, v)
}

// Has reports whether a claim is present at all, which is different from
// present and empty.
func (t *Token) Has(name string) bool {
	_, ok := t.claims[name]
	return ok
}

func (t *Token) str(name string) string {
	var s string
	if raw, ok := t.claims[name]; ok {
		json.Unmarshal(raw, &s)
	}
	return s
}

func (t *Token) boolean(name string) bool {
	var b bool
	if raw, ok := t.claims[name]; ok {
		json.Unmarshal(raw, &b)
	}
	return b
}

// The NumericDates time can hold: 0001-01-01 and 9999-12-31T23:59:59 UTC.
const (
	minNumericDate = -62135596800
	maxNumericDate = 253402300799
)

// time reads a NumericDate (RFC 7519 §2): a JSON number of seconds since the
// epoch, possibly with a fraction. It reports false for a claim that is
// absent, and for one that is present but is not a NumericDate this package
// accepts: not a number (null included), or outside years 1 to 9999
// (-62135596800 to 253402300799 seconds, the dates time.Time holds).
// [Token.Has] tells the two apart.
func (t *Token) time(name string) (time.Time, bool) {
	raw, ok := t.claims[name]
	if !ok {
		return time.Time{}, false
	}
	// ⛔ null is not a number (RFC 7519 §2), yet json.Unmarshal reads it into a
	// float64 without error and leaves 0: {"nbf":null} was a date in 1970.
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return time.Time{}, false
	}
	var seconds float64
	if err := json.Unmarshal(raw, &seconds); err != nil {
		return time.Time{}, false
	}
	// ⛔ Converting a float beyond the int64 range is not defined in Go and
	// gives the most NEGATIVE value on amd64 and arm64: an "nbf" of 1e19, a
	// date in the far future, read as one in the far past, and a token not yet
	// valid was accepted (found by FuzzClaims). Until v0.12.0 such a value was
	// clamped to year 1 or 9999, which kept the order but made exp 1e308 a token
	// that never expires; it is now refused. The bounds are inclusive.
	if !(seconds >= minNumericDate && seconds < maxNumericDate+1) {
		return time.Time{}, false // also NaN, which JSON cannot carry
	}
	whole, frac := int64(seconds), seconds-float64(int64(seconds))
	return time.Unix(whole, int64(frac*float64(time.Second))), true
}
