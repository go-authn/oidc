package oidc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/go-authn/oidc"
)

// rsSigned signs header.payload with the provider's RSA key, byte for byte as
// given: a JSON encoder would never write a duplicate name, and a signature
// that is VALID makes the payload's refusal the only one possible.
func rsSigned(t *testing.T, p *provider, header, payload string) string {
	t.Helper()
	signed := b64([]byte(header)) + "." + b64([]byte(payload))
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}

// ⛔ RFC 7515 4.1.11 and RFC 7519 4, end to end: a correctly signed token that
// carries a crit header, or two claims of one name, is refused, and the same
// token without the defect is accepted (so the refusal is the defect's).
func TestASignedTokenWithACritOrADuplicateClaimIsRefused(t *testing.T) {
	p := newProvider(t)
	v := verifier(t, p, oidc.Config{})
	iss := p.URL
	exp := time.Now().Add(time.Hour).Unix()
	good := fmt.Sprintf(`{"iss":%q,"sub":"u","aud":"fileshare","exp":%d}`, iss, exp)
	hdr := `{"alg":"RS256","kid":"rsa-1"}`

	if _, err := v.Verify(context.Background(), rsSigned(t, p, hdr, good)); err != nil {
		t.Fatalf("the control token was refused: %v", err)
	}
	mustRefuse(t, v, rsSigned(t, p, `{"alg":"RS256","kid":"rsa-1","crit":["exp"],"exp":1}`, good), "crit")
	mustRefuse(t, v, rsSigned(t, p, `{"alg":"RS256","kid":"rsa-1","crit":[]}`, good), "crit")
	dupAud := fmt.Sprintf(`{"iss":%q,"sub":"u","aud":"other","aud":"fileshare","exp":%d}`, iss, exp)
	mustRefuse(t, v, rsSigned(t, p, hdr, dupAud), "occurs twice")
	dupExp := fmt.Sprintf(`{"iss":%q,"sub":"u","aud":"fileshare","exp":1,"exp":%d}`, iss, exp)
	mustRefuse(t, v, rsSigned(t, p, hdr, dupExp), "occurs twice")
}
