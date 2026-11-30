// Package identitytest signs Access-style tokens with a throwaway key, for
// tests. It can produce a JWT, never an identity.Identity: tests still have
// to pass through identity.Verifier to get one.
package identitytest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/identity"
)

const (
	Issuer   = "https://team.cloudflareaccess.com"
	Audience = "aud-of-the-test-application"
	KeyID    = "test-key"
)

// Signer holds a test RSA key.
type Signer struct {
	Key *rsa.PrivateKey
	Now func() time.Time
}

// New generates a key. It panics on failure, which only tests will see.
func New() *Signer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Signer{Key: k, Now: time.Now}
}

// Keys is the key set a Verifier should trust for this signer.
func (s *Signer) Keys() identity.StaticKeys {
	return identity.StaticKeys{KeyID: &s.Key.PublicKey}
}

// Token is a valid token for email, good for ten minutes.
func (s *Signer) Token(email string) string {
	return s.Sign(map[string]any{
		"iss": Issuer, "aud": []string{Audience}, "email": email, "type": "app",
		"iat": s.Now().Add(-time.Minute).Unix(), "nbf": s.Now().Add(-time.Minute).Unix(), "exp": s.Now().Add(10 * time.Minute).Unix(),
	})
}

// Sign signs arbitrary claims with the test key id.
func (s *Signer) Sign(claims map[string]any) string {
	return SignWith(s.Key, KeyID, claims)
}

// SignWith signs claims with any key and key id.
func SignWith(key *rsa.PrivateKey, kid string, claims map[string]any) string {
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := enc(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}
