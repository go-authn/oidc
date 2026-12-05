package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// These assertions sort first and turn a crash into a failure, so that a broken
// client rule is reported as an assertion and not as a panic further down.

func TestWrappedClientAcceptsAnHTTPSHopWithoutAPolicyOfItsOwn(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("a client with no CheckRedirect crashed on an https hop: %v", r)
		}
	}()
	c := withCleartextRefusal(&http.Client{})
	req := httptest.NewRequest(http.MethodGet, "https://issuer.example/next", nil)
	if err := c.CheckRedirect(req, []*http.Request{req}); err != nil {
		t.Errorf("an https hop was refused: %v", err)
	}
	cleartext := httptest.NewRequest(http.MethodGet, "http://keys.attacker.test/hop", nil)
	if err := c.CheckRedirect(cleartext, []*http.Request{req}); err == nil {
		t.Error("a cleartext hop was accepted")
	}
}

func TestNewWithoutAClientGetsOneThatRefusesCleartextHops(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("New without a client crashed: %v", r)
		}
	}()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	}))
	defer srv.Close()
	// The default client is built inside New and kept by the Verifier. The
	// URLs are loopback http, which is allowed.
	v, err := New(context.Background(), Config{Issuer: srv.URL, Audience: "app", JWKSURL: srv.URL + "/jwks"})
	if err != nil || v == nil {
		t.Fatalf("New: %v", err)
	}
	if v.cfg.Client == nil || v.cfg.Client.CheckRedirect == nil || v.cfg.Client.Timeout == 0 {
		t.Error("the default client has no redirect policy or no timeout")
	}
}
