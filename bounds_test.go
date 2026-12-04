// SPDX-License-Identifier: BSD-3-Clause

package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A token longer than MaxTokenBytes is refused before it is decoded; one of
// exactly that length is read (and refused for being no token).
func TestATokenAboveTheMaximumSizeIsRefused(t *testing.T) {
	v := &Verifier{}
	_, err := v.Verify(context.Background(), strings.Repeat("a", MaxTokenBytes+1))
	if err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("a token of MaxTokenBytes+1 bytes: %v", err)
	}
	_, err = v.Verify(context.Background(), strings.Repeat("a", MaxTokenBytes))
	if err == nil || strings.Contains(err.Error(), "at most") {
		t.Fatalf("a token of MaxTokenBytes bytes was refused for its size: %v", err)
	}
}

// A caller that gave up does not pay for the remaining candidate keys.
func TestTheContextIsCheckedBetweenCandidateKeys(t *testing.T) {
	var untyped []pubKey
	for range 3 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		untyped = append(untyped, pubKey{key: &k.PublicKey})
	}
	ks := &keySet{untyped: untyped, url: "http://127.0.0.1:1/", client: &http.Client{}, minRefresh: time.Hour}
	sig := make([]byte, 64)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ks.tryHeld(ctx, joseHeader{Alg: "ES256"}, []byte("h.p"), sig); err != context.Canceled {
		t.Errorf("a cancelled context: %v", err)
	}
	if err := ks.tryHeld(context.Background(), joseHeader{Alg: "ES256"}, []byte("h.p"), sig); err != errBadSignature {
		t.Errorf("a live context, a bad signature: %v", err)
	}
	if err := ks.check(ctx, joseHeader{Alg: "ES256"}, []byte("h.p"), sig); err != context.Canceled {
		t.Errorf("check with a cancelled context: %v", err)
	}
}

// A key-set endpoint that never answers, read through a Client with no
// timeout, must not hold the shared refresh for ever: the next refresh after it
// runs is a new fetch, not a wait on the dead one.
func TestAHungKeySetDoesNotBlockLaterRefreshes(t *testing.T) {
	old := fetchTimeout
	fetchTimeout = 100 * time.Millisecond
	defer func() { fetchTimeout = old }()

	release := make(chan struct{})
	defer close(release)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	ks := &keySet{url: srv.URL, client: &http.Client{}, minRefresh: time.Millisecond}

	start := time.Now()
	if err := ks.refresh(context.Background(), ""); err == nil {
		t.Fatal("a silent endpoint answered")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the refresh took %s", d)
	}
	ks.mu.Lock()
	stuck := ks.inflight != nil
	ks.mu.Unlock()
	if stuck {
		t.Fatal("the shared slot is still held after the fetch ended")
	}
	time.Sleep(5 * time.Millisecond) // past minRefresh
	start = time.Now()
	if err := ks.refresh(context.Background(), ""); err == nil {
		t.Fatal("a silent endpoint answered the second time")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the second refresh took %s", d)
	}
}

// A signature the held keys verify is accepted without asking the issuer.
func TestAValidSignatureIsAcceptedWithoutARefresh(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := []byte("h.p")
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	ks := &keySet{url: srv.URL, client: srv.Client(), untyped: []pubKey{{key: &k.PublicKey}}}
	if err := ks.check(context.Background(), joseHeader{Alg: "ES256"}, signed, sig); err != nil || hits != 0 {
		t.Fatalf("a valid signature: %v, %d fetch(es)", err, hits)
	}
}

// flipCtx reports no error until its flag is set, then context.Canceled; Done
// never fires. It lets a test end the caller's context at an exact step.
type flipCtx struct {
	context.Context
	mu   sync.Mutex
	done bool
}

func (c *flipCtx) set()                  { c.mu.Lock(); c.done = true; c.mu.Unlock() }
func (c *flipCtx) Done() <-chan struct{} { return nil }
func (c *flipCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return context.Canceled
	}
	return nil
}

func ecJWKS(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := base64.RawURLEncoding
	x, y := k.PublicKey.X.FillBytes(make([]byte, 32)), k.PublicKey.Y.FillBytes(make([]byte, 32))
	return `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"` + b.EncodeToString(x) +
		`","y":"` + b.EncodeToString(y) + `"}]}`
}

// check answers the context's error, not a bad signature, when the caller's
// context ends before the first candidate, or after the refresh; and a live
// context with a wrong signature gets the signature's answers.
func TestCheckSeparatesAContextEndFromABadSignature(t *testing.T) {
	var onFetch func()
	body := ecJWKS(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onFetch != nil {
			onFetch()
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	newSet := func() *keySet {
		ks := &keySet{url: srv.URL, client: srv.Client(), minRefresh: time.Millisecond}
		onFetch = nil
		if err := ks.fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // past minRefresh
		return ks
	}
	sig := make([]byte, 64)
	hdr := joseHeader{Alg: "ES256", Kid: "k1"}

	// Ended before the first candidate: no fetch.
	fetched := false
	ks := newSet()
	onFetch = func() { fetched = true }
	ctx := &flipCtx{Context: context.Background()}
	ctx.set()
	if err := ks.check(ctx, hdr, []byte("h.p"), sig); err != context.Canceled || fetched {
		t.Errorf("ended before the first candidate: %v, fetched %v", err, fetched)
	}

	// Ended during the refresh: the second pass answers the context's error.
	ks = newSet()
	ctx = &flipCtx{Context: context.Background()}
	onFetch = ctx.set
	if err := ks.check(ctx, hdr, []byte("h.p"), sig); err != context.Canceled {
		t.Errorf("ended during the refresh: %v", err)
	}

	// A refresh that minRefresh refuses is its own answer, not a second pass.
	ks = newSet()
	ks.minRefresh = time.Hour
	err0 := ks.check(context.Background(), joseHeader{Alg: "ES256", Kid: "nope"}, []byte("h.p"), sig)
	if err0 == nil || !strings.Contains(err0.Error(), "was asked for") {
		t.Errorf("a refresh refused by minRefresh: %v", err0)
	}

	// A live context: the signature is wrong, and the kid is or is not known.
	ks = newSet()
	if err := ks.check(context.Background(), hdr, []byte("h.p"), sig); err != errBadSignature {
		t.Errorf("a known kid, a wrong signature: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	err := ks.check(context.Background(), joseHeader{Alg: "ES256", Kid: "nope"}, []byte("h.p"), sig)
	if err == nil || !strings.Contains(err.Error(), "publishes no key") {
		t.Errorf("an unknown kid: %v", err)
	}
}
