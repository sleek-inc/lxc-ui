package identity

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/pqtls"
)

func jwk(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}
}

func TestJWKSFetchAndCache(t *testing.T) {
	var hits atomic.Int32
	keys := atomic.Value{}
	keys.Store([]any{jwk("k1", &testKey.PublicKey)})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"keys": keys.Load(), "public_cert": map[string]any{"kid": "k1", "cert": "x"}})
	}))
	defer srv.Close()

	now := testNow
	c := NewJWKS(srv.URL, srv.Client())
	c.now = func() time.Time { return now }
	ctx := context.Background()

	k, err := c.Key(ctx, "k1")
	if err != nil || k.N.Cmp(testKey.N) != 0 {
		t.Fatalf("Key(k1) = %v, %v", k, err)
	}
	if _, err := c.Key(ctx, "k1"); err != nil || hits.Load() != 1 {
		t.Fatalf("second lookup refetched: hits=%d err=%v", hits.Load(), err)
	}
	// An unknown kid inside the refetch interval does not hammer Cloudflare.
	if _, err := c.Key(ctx, "k2"); !errors.Is(err, ErrUnknownKey) || hits.Load() != 1 {
		t.Fatalf("unknown kid: hits=%d err=%v", hits.Load(), err)
	}
	// After rotation, the new key is picked up once the interval has passed.
	keys.Store([]any{jwk("k1", &testKey.PublicKey), jwk("k2", &otherKey.PublicKey)})
	now = now.Add(minRefetch + time.Second)
	k, err = c.Key(ctx, "k2")
	if err != nil || k.N.Cmp(otherKey.N) != 0 || hits.Load() != 2 {
		t.Fatalf("after rotation: hits=%d err=%v", hits.Load(), err)
	}
	// A key Cloudflare has dropped stops working after the next refresh.
	keys.Store([]any{jwk("k2", &otherKey.PublicKey)})
	now = now.Add(maxAge + time.Second)
	if _, err := c.Key(ctx, "k1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("dropped key still accepted: %v", err)
	}
}

func TestJWKSKeepsKeysWhenFetchFails(t *testing.T) {
	fail := atomic.Bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk("k1", &testKey.PublicKey)}})
	}))
	defer srv.Close()
	now := testNow
	c := NewJWKS(srv.URL, srv.Client())
	c.now = func() time.Time { return now }
	if _, err := c.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	now = now.Add(maxAge + time.Second)
	if _, err := c.Key(context.Background(), "k1"); err != nil {
		t.Fatalf("known key lost during an outage: %v", err)
	}
	if _, err := c.Key(context.Background(), "k9"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key during an outage: %v", err)
	}
}

func TestJWKSWithNoKeysRefusesAll(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := NewJWKS(srv.URL, srv.Client())
	if _, err := c.Key(context.Background(), "k1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("error = %v, want ErrUnknownKey", err)
	}
}

func TestJWKSSkipsUnusableKeys(t *testing.T) {
	weak := mustKey(1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]any{"kid": "ec", "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
			jwk("weak", &weak.PublicKey),
			map[string]any{"kid": "hs", "kty": "RSA", "alg": "HS256", "n": b64(testKey.N.Bytes()), "e": "AQAB"},
			map[string]any{"kid": "", "kty": "RSA", "n": b64(testKey.N.Bytes()), "e": "AQAB"},
			map[string]any{"kid": "bad-e", "kty": "RSA", "n": b64(testKey.N.Bytes()), "e": b64([]byte{1})},
			map[string]any{"kid": "enc", "kty": "RSA", "use": "enc", "n": b64(testKey.N.Bytes()), "e": "AQAB"},
			jwk("good", &testKey.PublicKey),
		}})
	}))
	defer srv.Close()
	c := NewJWKS(srv.URL, srv.Client())
	for _, kid := range []string{"ec", "weak", "hs", "", "bad-e", "enc"} {
		if _, err := c.Key(context.Background(), kid); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("kid %q accepted: %v", kid, err)
		}
	}
	if _, err := c.Key(context.Background(), "good"); err != nil {
		t.Errorf("good key refused: %v", err)
	}
}

// End to end: a verifier backed by a JWKS endpoint.
func TestVerifyWithJWKS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk(testKid, &testKey.PublicKey)}})
	}))
	defer srv.Close()
	v, err := NewVerifier(Config{
		Issuer: testIssuer, Audience: testAud,
		Keys:    NewJWKS(srv.URL, srv.Client()),
		Tenants: mapLookup{"alice@example.com": "alice"},
		Now:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), goodClaims()))); err != nil {
		t.Fatalf("good token: %v", err)
	}
	if _, err := v.Verify(reqWith(signRS256(otherKey, goodHeader(), goodClaims()))); !errors.Is(err, ErrSignature) {
		t.Fatalf("unknown signer: %v", err)
	}
}

func TestJWKSDropsKeysAfterHardLimit(t *testing.T) {
	fail := atomic.Bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk("k1", &testKey.PublicKey)}})
	}))
	defer srv.Close()
	now := testNow
	c := NewJWKS(srv.URL, srv.Client())
	c.now = func() time.Time { return now }
	if _, err := c.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	now = now.Add(hardMaxAge + time.Second)
	if _, err := c.Key(context.Background(), "k1"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("stale key set still trusted after %v: %v", hardMaxAge, err)
	}
}

// The key set is fetched over TLS 1.3 with hybrid ML-KEM key exchange only.
func TestDefaultKeySetClientIsPostQuantumOnly(t *testing.T) {
	j := NewJWKS("https://team.cloudflareaccess.com", nil)
	tr, ok := j.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatalf("default client has no TLS policy: %#v", j.client.Transport)
	}
	cfg := tr.TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS13 || !slices.Equal(cfg.CurvePreferences, pqtls.Groups) || cfg.VerifyConnection == nil {
		t.Fatalf("default client TLS policy: min %x, groups %v", cfg.MinVersion, cfg.CurvePreferences)
	}
}
