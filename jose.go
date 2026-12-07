// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"math/big"
	"sort"
	"strings"
	"unicode/utf8"
)

// A jose header is the first part of a token: what signed it, and with which
// key.
type joseHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// knownHeaderNames are the Header Parameter names registered for JWS and JWE
// (RFC 7515 4.1, RFC 7516 4.1, RFC 7797 3, RFC 7518 for the ones they add).
var knownHeaderNames = []string{
	"alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty",
	"crit", "enc", "zip", "b64", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
}

// checkHeaderNames refuses a JOSE Header whose member names are not unique
// (RFC 7515 4: they MUST be, and a parser either rejects a duplicate or keeps
// the lexically last one) and one that spells a registered name in another
// case.
//
// ⛔ encoding/json does neither: it keeps the last duplicate AND folds case, so
// {"typ":"JWT","TYP":"at+jwt"} filled Typ with at+jwt. Names are compared
// after unescaping ("typ" is "typ"). Only the top-level names are
// examined: the members of a nested value (a "jwk") are not Header Parameters.
// An unregistered name is held to uniqueness but not to a case, since it has
// no spelling to be a variant of. The header must be a single JSON object.
func checkHeaderNames(raw []byte) error {
	return walkMembers(raw, "parameter", "RFC 7515 4", func(name string, value json.RawMessage) error {
		for _, known := range knownHeaderNames {
			if name != known && strings.EqualFold(name, known) {
				return fmt.Errorf("the parameter %s is a spelling of %q in another case", clip(name), known)
			}
		}
		if name == "b64" {
			var b bool
			if json.Unmarshal(value, &b) == nil && !b {
				return fmt.Errorf("b64 is false: an unencoded payload (RFC 7797) is not implemented, and RFC 7797 6 requires it in crit")
			}
		}
		if name == "crit" {
			return checkCrit(value)
		}
		return nil
	})
}

// checkClaimNames refuses a JWT Claims Set in which a claim name occurs twice
// (RFC 7519 4: the names MUST be unique, and a parser either rejects a
// duplicate or keeps the lexically last one; this one rejects). Names are
// compared after unescaping, and case is significant for a claim (Claim Names
// are case sensitive, RFC 7519 10.1.1), so only an exact repeat is refused.
func checkClaimNames(raw []byte) error {
	return walkMembers(raw, "claim", "RFC 7519 4", nil)
}

// checkCrit refuses every "crit" header (RFC 7515 4.1.11). The parameter lists
// extensions "that MUST be understood and processed", and a recipient that
// does not understand one MUST treat the JWS as invalid. This package
// implements no extension ("b64", RFC 7797, is one: it MUST be listed in crit
// and is refused as unimplemented), so a non-empty list of strings
// is refused for what it names, and the rest are refused as malformed: the
// list is empty (a producer MUST NOT send "[]"), is not an array, holds
// something that is not a non-empty string, repeats a name, or names a
// Header Parameter that RFC 7515 or RFC 7518 itself defines (a recipient MAY
// consider that invalid; here it is).
func checkCrit(value json.RawMessage) error {
	var list []json.RawMessage
	if err := json.Unmarshal(value, &list); err != nil || list == nil {
		return fmt.Errorf("crit is not an array (RFC 7515 4.1.11)")
	}
	if len(list) == 0 {
		return fmt.Errorf("crit is empty (RFC 7515 4.1.11)")
	}
	seen := map[string]bool{}
	for _, item := range list {
		var name string
		if err := json.Unmarshal(item, &name); err != nil || name == "" {
			return fmt.Errorf("crit holds %s, not a parameter name (RFC 7515 4.1.11)", clip(string(item)))
		}
		if seen[name] {
			return fmt.Errorf("crit names %s twice (RFC 7515 4.1.11)", clip(name))
		}
		seen[name] = true
		if definedHeaderName(name) {
			return fmt.Errorf("crit names %s, a Header Parameter the specification defines (RFC 7515 4.1.11)", clip(name))
		}
	}
	return fmt.Errorf("crit names %s, and this verifier understands no extension (RFC 7515 4.1.11)", clipList(sortedKeys(seen)))
}

// clipList quotes at most maxCritEcho of items, each clipped, and counts the
// rest.
func clipList(items []string) string {
	more := len(items) - maxCritEcho
	if more > 0 {
		items = items[:maxCritEcho]
	}
	out := make([]string, 0, len(items)+1)
	for _, s := range items {
		out = append(out, clip(s))
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(out, ", ")
}

// maxEcho bounds how much of a token's own text an error repeats: the header
// is attacker-chosen and a log line should not grow with it.
const maxEcho = 64

// maxCritEcho bounds how many names a refusal lists (crit names, audiences).
const maxCritEcho = 4

// clip quotes s for an error message, cutting it to maxEcho bytes (on a rune
// boundary) and saying how long it was.
func clip(s string) string {
	if len(s) <= maxEcho {
		return fmt.Sprintf("%q", s)
	}
	cut := min(maxEcho, len(s))
	for cut > 0 && cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%q...(%d bytes)", s[:cut], len(s))
}

// definedHeaderName reports whether name is a registered Header Parameter that
// may not be listed in crit. "b64" is the one registered name that RFC 7797
// REQUIRES in crit: it is an extension, refused by checkCrit as one.
func definedHeaderName(name string) bool {
	for _, known := range knownHeaderNames {
		if name == known && name != "b64" {
			return true
		}
	}
	return false
}

// walkMembers reads raw as one JSON object, refusing a name that occurs twice
// and trailing data, and calls each (when not nil) with every name and value.
func walkMembers(raw []byte, noun, rfc string, each func(name string, value json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("the next %s name: %w", noun, err)
		}
		name := tok.(string) // inside an object, a Token is a string key or a syntax error
		if seen[name] {
			return fmt.Errorf("the %s %s occurs twice (%s)", noun, clip(name), rfc)
		}
		seen[name] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("the value of %s: %w", clip(name), err)
		}
		if each != nil {
			if err := each(name, value); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return fmt.Errorf("the end of the object: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("data after the JSON object")
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// split takes a compact serialisation apart without verifying anything.
//
// The signing input is the first two parts JOINED BY A DOT, exactly as they
// arrived -- not re-encoded from the decoded values. Two encodings of the same
// JSON have different signatures, and re-encoding is how a verifier ends up
// checking a signature over bytes the issuer never signed.
func split(raw string) (header joseHeader, payload, signed, signature []byte, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return header, nil, nil, nil, fmt.Errorf("oidc: a token has three parts and this has %d", len(parts))
	}
	rawHeader, err := decode(parts[0])
	if err != nil {
		return header, nil, nil, nil, fmt.Errorf("oidc: the header: %w", err)
	}
	if err := checkHeaderNames(rawHeader); err != nil {
		return header, nil, nil, nil, fmt.Errorf("oidc: the header: %w", err)
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return header, nil, nil, nil, fmt.Errorf("oidc: the header is not JSON: %w", err)
	}
	if payload, err = decode(parts[1]); err != nil {
		return header, nil, nil, nil, fmt.Errorf("oidc: the payload: %w", err)
	}
	if signature, err = decode(parts[2]); err != nil {
		return header, nil, nil, nil, fmt.Errorf("oidc: the signature: %w", err)
	}
	return header, payload, []byte(parts[0] + "." + parts[1]), signature, nil
}

// decode is base64url without padding, which is what JOSE uses (RFC 7515 §2),
// in its one canonical spelling.
//
// ⛔ Go's decoder skips \r and \n even in Strict mode, and without Strict it
// accepts non-zero trailing bits: one signed token then verified as several
// different strings, which defeats anything keyed on the token as sent -- a
// denylist, a replay cache (security audit). Anything outside the base64url
// alphabet is refused first.
func decode(s string) ([]byte, error) {
	if i := strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}); i >= 0 {
		return nil, fmt.Errorf("oidc: %q at offset %d is not base64url", s[i], i)
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// verifySignature checks one signature with one key.
//
// ⛔ The algorithm comes from the KEY as much as from the header: a token
// claiming RS256 is checked with an RSA key or refused, never with whatever
// key happens to have the right kid. That is the other half of refusing HMAC
// -- an attacker who can choose the algorithm chooses what the key means.
func verifySignature(alg string, key any, signed, signature []byte) error {
	h, err := hashFor(alg)
	if err != nil {
		return err
	}
	var digest []byte
	if h != 0 {
		hasher := h.New()
		hasher.Write(signed)
		digest = hasher.Sum(nil)
	}
	switch {
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"):
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("oidc: the token says %s and the key is %T", alg, key)
		}
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, h, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		return rsa.VerifyPKCS1v15(pub, h, digest, signature)
	case strings.HasPrefix(alg, "ES"):
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("oidc: the token says %s and the key is %T", alg, key)
		}
		// RFC 7518 §3.4: ES256 is P-256 with SHA-256, ES384 P-384 with
		// SHA-384, ES512 P-521 with SHA-512. A key on another curve is not the
		// key of that algorithm.
		if want := curveOfAlg(alg); pub.Curve != want {
			return fmt.Errorf("oidc: the token says %s and the key is on %s", alg, pub.Curve.Params().Name)
		}
		// JOSE writes an ECDSA signature as r||s, each padded to the curve's
		// byte length (RFC 7518 §3.4) -- not the ASN.1 sequence
		// ecdsa.VerifyASN1 takes.
		n := (pub.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*n {
			return fmt.Errorf("oidc: an %s signature is %d bytes and this is %d", alg, 2*n, len(signature))
		}
		r := new(big.Int).SetBytes(signature[:n])
		s := new(big.Int).SetBytes(signature[n:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errBadSignature
		}
		return nil
	case alg == "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("oidc: the token says EdDSA and the key is %T", key)
		}
		if !ed25519.Verify(pub, signed, signature) {
			return errBadSignature
		}
		return nil
	}
	return fmt.Errorf("oidc: nothing here verifies %q", alg)
}

// curveOfAlg is the curve an ES algorithm is defined on (RFC 7518 §3.4).
func curveOfAlg(alg string) elliptic.Curve {
	switch alg {
	case "ES256":
		return elliptic.P256()
	case "ES384":
		return elliptic.P384()
	}
	return elliptic.P521()
}

// hashFor is the digest an algorithm signs over. EdDSA signs the message
// itself, and answers 0.
func hashFor(alg string) (crypto.Hash, error) {
	switch alg {
	case "RS256", "PS256", "ES256":
		return crypto.SHA256, nil
	case "RS384", "PS384", "ES384":
		return crypto.SHA384, nil
	case "RS512", "PS512", "ES512":
		return crypto.SHA512, nil
	case "EdDSA":
		return 0, nil
	}
	return 0, fmt.Errorf("oidc: nothing here verifies %q", alg)
}

// signatureAlgorithms are the ones this package will ever accept.
//
// ⛔ HMAC (HS256 and friends) is deliberately absent and is not an oversight.
// It takes a SHARED secret, and a verifier that reaches for the issuer's
// public key to check one accepts a token anybody can mint: the key is
// public. An issuer that signs ID tokens with HS256 shares a secret with each
// client, which is a different design from this one, and mixing the two is
// the oldest JWT vulnerability there is.
var signatureAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

var _ hash.Hash // for the crypto/sha imports, which register the hashes

func init() {
	// The hashes must be linked in for crypto.Hash.New to work; importing
	// them for their side effect is how that is done, and naming them here
	// keeps a tidy-up from removing the imports.
	_ = sha256.New
	_ = sha512.New
}
