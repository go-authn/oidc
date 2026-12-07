package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// v0.11.0: only an IP literal is loopback. localhost and *.localhost over http
// are refused as issuer and as key-set URL (RFC 8252 section 8.3 asks for the
// literal; RFC 6761 section 6.3 only lets an application recognize the name).
// The refusal happens before any request, so no server is needed.
func TestLocalhostNamesAreRefusedOverHTTP(t *testing.T) {
	keys := httptest.NewServer(http.NotFoundHandler())
	defer keys.Close() // 127.0.0.1: the control that is accepted as an issuer

	for _, u := range []string{
		"http://localhost:8080",
		"http://LOCALHOST:8080",
		"http://localhost.:8080",
		"http://idp.localhost",
		"http://a.b.localhost:9000/realm",
	} {
		_, err := New(context.Background(), Config{Issuer: u, Audience: "app", JWKSURL: "https://keys.example/jwks"})
		// The message must be the scheme refusal, not a later network failure.
		if err == nil || !strings.Contains(err.Error(), "not https") {
			t.Errorf("issuer %q: want the not-https refusal, got %v", u, err)
		}
		_, err = New(context.Background(), Config{Issuer: keys.URL, Audience: "app", JWKSURL: u + "/jwks"})
		if err == nil || !strings.Contains(err.Error(), "not https") {
			t.Errorf("jwks_url %q: want the not-https refusal, got %v", u+"/jwks", err)
		}
	}
}

// v0.11.0: a redirect from https to http is refused even when the target is the
// loopback IP literal, and the cleartext request is never made.
func TestHTTPSToHTTPRedirectIsRefusedEvenToLoopback(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"keys":[]}`))
	}))
	defer plain.Close() // http://127.0.0.1:port
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/jwks", http.StatusFound)
	}))
	defer secure.Close()

	// A caller's client (here the TLS test client) gets the same policy as the
	// default one, so both paths are exercised.
	for name, client := range map[string]*http.Client{
		"caller's client": secure.Client(),
		"wrapped client":  withCleartextRefusal(secure.Client()),
	} {
		hits.Store(0)
		_, err := New(context.Background(), Config{Issuer: plain.URL, Audience: "app",
			JWKSURL: secure.URL + "/jwks", Client: client})
		if err == nil {
			t.Errorf("%s: an https -> http redirect to 127.0.0.1 was followed", name)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("%s: the cleartext hop was requested %d times", name, n)
		}
	}
}
