package oidc

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// ⛔ https -> http -> https ends on https, so the check of the LAST url alone
// (stillHTTPS) passes it, yet whoever answered on the cleartext hop chose the
// key set. A caller's client must be refused at the hop, before any cleartext
// request, exactly as the default client is.
func TestAChainThroughCleartextIsRefusedAtTheHopForACallersClient(t *testing.T) {
	var cleartextHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleartextHits.Add(1)
		http.Redirect(w, r, "https://issuer.example/good", http.StatusFound)
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/good" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/good","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
			return
		}
		http.Redirect(w, r, "http://keys.attacker.test/hop", http.StatusFound)
	}))
	defer tlsSrv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test CA only; the https leg is not under test
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(addr); port == "443" {
				return net.Dial(network, tlsSrv.Listener.Addr().String())
			}
			return net.Dial(network, plain.Listener.Addr().String())
		},
	}
	own := errors.New("the caller's own policy ran")
	var ownCalls atomic.Int32
	cases := []struct {
		name string
		cfg  Config
	}{
		{"key set", Config{Issuer: "https://issuer.example", Audience: "app", JWKSURL: "https://issuer.example/jwks"}},
		{"discovery", Config{Issuer: "https://issuer.example", Audience: "app"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleartextHits.Store(0)
			caller := &http.Client{Transport: tr}
			tc.cfg.Client = caller
			if _, err := New(context.Background(), tc.cfg); err == nil {
				t.Fatal("a chain through http:// was accepted for a caller's client")
			}
			if n := cleartextHits.Load(); n != 0 {
				t.Errorf("%d cleartext request(s) were made", n)
			}
			if caller.CheckRedirect != nil {
				t.Error("the caller's client was modified")
			}
		})
	}
	// The caller's own CheckRedirect still runs on an https hop, after ours.
	tlsHop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/good", http.StatusFound)
			return
		}
		w.Write([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	}))
	defer tlsHop.Close()
	// A caller's client with no policy of its own still follows an https hop.
	plainCaller := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // test CA only
	if _, err := New(context.Background(), Config{Issuer: "https://issuer.example", Audience: "app", JWKSURL: tlsHop.URL + "/start", Client: plainCaller}); err != nil {
		t.Errorf("an https redirect was refused for a client with no CheckRedirect: %v", err)
	}
	caller := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // test CA only
		CheckRedirect: func(*http.Request, []*http.Request) error {
			ownCalls.Add(1)
			return own
		},
	}
	_, err := New(context.Background(), Config{Issuer: "https://issuer.example", Audience: "app", JWKSURL: tlsHop.URL + "/start", Client: caller})
	if !errors.Is(err, own) || ownCalls.Load() != 1 {
		t.Errorf("the caller's CheckRedirect did not run once on an https hop: calls=%d err=%v", ownCalls.Load(), err)
	}
}
