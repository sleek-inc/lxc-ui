package identity

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/pqtls"
)

const (
	certsPath = "/cdn-cgi/access/certs"
	// minRefetch bounds how often an unknown kid can trigger a fetch.
	minRefetch = time.Minute
	// maxAge is how long a key set is used before it is refreshed.
	maxAge = time.Hour
	// hardMaxAge is how long a stale key set survives failed refreshes.
	// After that no key is trusted and every request is refused.
	hardMaxAge = 24 * time.Hour
	maxJWKSLen = 1 << 20
)

// JWKS fetches and caches the Access team's signing keys.
type JWKS struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time // last successful fetch
	tried   time.Time // last attempt
}

// NewJWKS reads keys from base + /cdn-cgi/access/certs. base is the issuer.
func NewJWKS(base string, client *http.Client) *JWKS {
	if client == nil {
		// Access's key set is served by Cloudflare, which does hybrid
		// ML-KEM; a key set fetched any other way is not fetched.
		client = pqtls.Client(5 * time.Second)
	}
	return &JWKS{url: strings.TrimRight(base, "/") + certsPath, client: client, now: time.Now}
}

// Key returns the RSA key for kid, refreshing the set when it is stale or when
// kid is new, at most once per minRefetch.
func (j *JWKS) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	var fetchErr error
	canTry := func() bool { return j.tried.IsZero() || now.Sub(j.tried) >= minRefetch }

	if (j.keys == nil || now.Sub(j.fetched) > maxAge) && canTry() {
		fetchErr = j.refresh(ctx, now)
	}
	if j.keys != nil && now.Sub(j.fetched) > hardMaxAge {
		j.keys = nil
	}
	if k, ok := j.keys[kid]; ok && kid != "" {
		return k, nil
	}
	if canTry() {
		fetchErr = j.refresh(ctx, now)
		if k, ok := j.keys[kid]; ok && kid != "" {
			return k, nil
		}
	}
	if fetchErr != nil {
		return nil, fmt.Errorf("%w (key fetch failed: %v)", ErrUnknownKey, fetchErr)
	}
	return nil, ErrUnknownKey
}

func (j *JWKS) refresh(ctx context.Context, now time.Time) error {
	j.tried = now
	keys, err := j.fetch(ctx)
	if err != nil {
		return err
	}
	j.keys, j.fetched = keys, now
	return nil
}

type jwkSet struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func (j *JWKS) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", j.url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSLen+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSLen {
		return nil, fmt.Errorf("%s: key set is too large", j.url)
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%s: %v", j.url, err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kid == "" || k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "="))
		eb, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.E, "="))
		if err1 != nil || err2 != nil || len(eb) == 0 || len(eb) > 4 {
			continue
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if n.BitLen() < minKeyBits || e < 3 || e%2 == 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no usable RS256 key", j.url)
	}
	return keys, nil
}
