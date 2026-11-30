package identity

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer = "https://team.cloudflareaccess.com"
	testAud    = "4f1c9a0000000000000000000000000000000000000000000000000000000aud"
	testKid    = "test-key-1"
)

var (
	testNow  = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	testKey  = mustKey(2048)
	otherKey = mustKey(2048)
)

func mustKey(bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// signRS256 builds a compact JWT signed with key.
func signRS256(key *rsa.PrivateKey, header, claims map[string]any) string {
	in := b64(mustJSON(header)) + "." + b64(mustJSON(claims))
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + b64(sig)
}

func goodHeader() map[string]any {
	return map[string]any{"alg": "RS256", "kid": testKid, "typ": "JWT"}
}

func goodClaims() map[string]any {
	return map[string]any{
		"iss":   testIssuer,
		"aud":   []string{testAud},
		"email": "alice@example.com",
		"exp":   testNow.Add(10 * time.Minute).Unix(),
		"iat":   testNow.Add(-time.Minute).Unix(),
		"nbf":   testNow.Add(-time.Minute).Unix(),
		"type":  "app",
		"sub":   "7335d417-61da-459d-899c-0a01c76a2f94",
	}
}

type mapLookup map[string]string

func (m mapLookup) Project(email string) (string, error) {
	p, ok := m[email]
	if !ok {
		return "", ErrNoTenant
	}
	return p, nil
}

func testVerifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(Config{
		Issuer:   testIssuer,
		Audience: testAud,
		Keys:     StaticKeys{testKid: &testKey.PublicKey},
		Tenants:  mapLookup{"alice@example.com": "alice", "bob@example.com": "bob"},
		Now:      func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func reqWith(token string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	if token != "" {
		r.Header.Set(Header, token)
	}
	return r
}

func TestVerifyAccepts(t *testing.T) {
	v := testVerifier(t)
	id, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), goodClaims())))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.Email() != "alice@example.com" || id.Project() != "alice" {
		t.Fatalf("identity = %q/%q", id.Email(), id.Project())
	}
}

func TestVerifyAudienceForms(t *testing.T) {
	v := testVerifier(t)
	c := goodClaims()
	c["aud"] = testAud // a bare string is legal JWT
	if _, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), c))); err != nil {
		t.Errorf("string aud: %v", err)
	}
	c["aud"] = []string{"something-else", testAud}
	if _, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), c))); err != nil {
		t.Errorf("aud list containing ours: %v", err)
	}
}

func TestVerifyEmailIsNormalized(t *testing.T) {
	v := testVerifier(t)
	c := goodClaims()
	c["email"] = "Alice@Example.com"
	id, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), c)))
	if err != nil || id.Project() != "alice" || id.Email() != "alice@example.com" {
		t.Fatalf("got %v %v", id, err)
	}
}

// Every case here must be refused. The error is checked so that a case cannot
// pass for the wrong reason.
func TestVerifyRejects(t *testing.T) {
	type tc struct {
		name  string
		token func() string
		want  error
	}
	claims := func(mut func(map[string]any)) func() string {
		return func() string {
			c := goodClaims()
			mut(c)
			return signRS256(testKey, goodHeader(), c)
		}
	}
	header := func(mut func(map[string]any)) func() string {
		return func() string {
			h := goodHeader()
			mut(h)
			return signRS256(testKey, h, goodClaims())
		}
	}
	good := signRS256(testKey, goodHeader(), goodClaims())
	parts := strings.Split(good, ".")

	cases := []tc{
		{"no token", func() string { return "" }, ErrNoToken},
		{"two segments", func() string { return parts[0] + "." + parts[1] }, ErrMalformed},
		{"four segments", func() string { return good + ".x" }, ErrMalformed},
		{"not base64", func() string { return "!!!." + parts[1] + "." + parts[2] }, ErrMalformed},
		{"padded base64", func() string { return parts[0] + "=." + parts[1] + "." + parts[2] }, ErrMalformed},
		{"header not json", func() string { return b64([]byte("nope")) + "." + parts[1] + "." + parts[2] }, ErrMalformed},
		{"payload not json", func() string {
			in := parts[0] + "." + b64([]byte("nope"))
			sum := sha256.Sum256([]byte(in))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, testKey, crypto.SHA256, sum[:])
			return in + "." + b64(sig)
		}, ErrMalformed},
		{"oversized", func() string { return good + strings.Repeat("A", maxTokenLen) }, ErrMalformed},

		{"alg none", func() string {
			h := goodHeader()
			h["alg"] = "none"
			return b64(mustJSON(h)) + "." + b64(mustJSON(goodClaims())) + "."
		}, ErrAlgorithm},
		{"alg HS256 keyed with the public key", func() string {
			h := goodHeader()
			h["alg"] = "HS256"
			in := b64(mustJSON(h)) + "." + b64(mustJSON(goodClaims()))
			mac := hmac.New(sha256.New, x509.MarshalPKCS1PublicKey(&testKey.PublicKey))
			mac.Write([]byte(in))
			return in + "." + b64(mac.Sum(nil))
		}, ErrAlgorithm},
		{"alg RS384", header(func(h map[string]any) { h["alg"] = "RS384" }), ErrAlgorithm},
		{"alg missing", header(func(h map[string]any) { delete(h, "alg") }), ErrAlgorithm},
		{"kid missing", header(func(h map[string]any) { delete(h, "kid") }), ErrUnknownKey},
		{"kid unknown", header(func(h map[string]any) { h["kid"] = "someone-else" }), ErrUnknownKey},

		{"signed by an unknown key", func() string { return signRS256(otherKey, goodHeader(), goodClaims()) }, ErrSignature},
		{"payload swapped after signing", func() string {
			c := goodClaims()
			c["email"] = "bob@example.com"
			return parts[0] + "." + b64(mustJSON(c)) + "." + parts[2]
		}, ErrSignature},
		{"signature truncated", func() string { return parts[0] + "." + parts[1] + "." + parts[2][:20] }, ErrSignature},
		{"signature empty", func() string { return parts[0] + "." + parts[1] + "." }, ErrSignature},

		{"wrong issuer", claims(func(c map[string]any) { c["iss"] = "https://evil.cloudflareaccess.com" }), ErrIssuer},
		{"issuer with trailing slash", claims(func(c map[string]any) { c["iss"] = testIssuer + "/" }), ErrIssuer},
		{"issuer missing", claims(func(c map[string]any) { delete(c, "iss") }), ErrIssuer},
		{"wrong audience", claims(func(c map[string]any) { c["aud"] = []string{"another-app"} }), ErrAudience},
		{"audience missing", claims(func(c map[string]any) { delete(c, "aud") }), ErrAudience},
		{"audience empty list", claims(func(c map[string]any) { c["aud"] = []string{} }), ErrAudience},
		{"audience wrong type", claims(func(c map[string]any) { c["aud"] = 42 }), ErrMalformed},

		{"expired", claims(func(c map[string]any) { c["exp"] = testNow.Add(-time.Second).Unix() }), ErrExpired},
		{"expires this very second", claims(func(c map[string]any) { c["exp"] = testNow.Unix() }), ErrExpired},
		{"exp missing", claims(func(c map[string]any) { delete(c, "exp") }), ErrExpired},
		{"exp as string", claims(func(c map[string]any) { c["exp"] = "9999999999" }), ErrMalformed},
		{"not valid yet", claims(func(c map[string]any) { c["nbf"] = testNow.Add(5 * time.Minute).Unix() }), ErrNotYetValid},
		{"issued in the future", claims(func(c map[string]any) { c["iat"] = testNow.Add(5 * time.Minute).Unix() }), ErrNotYetValid},

		{"email missing (service token)", claims(func(c map[string]any) { delete(c, "email"); c["common_name"] = "svc.access" }), ErrNoEmail},
		{"email empty", claims(func(c map[string]any) { c["email"] = "" }), ErrNoEmail},
		{"email not an address", claims(func(c map[string]any) { c["email"] = "alice" }), ErrNoEmail},
		{"email with no project", claims(func(c map[string]any) { c["email"] = "mallory@example.com" }), ErrNoTenant},
	}
	v := testVerifier(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, err := v.Verify(reqWith(c.token()))
			if err == nil {
				t.Fatalf("accepted as %q/%q", id.Email(), id.Project())
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			if id != (Identity{}) {
				t.Fatalf("a refused request returned a non-zero identity: %+v", id)
			}
		})
	}
}

// The plain email headers Cloudflare also sends must never grant anything.
func TestVerifyIgnoresEmailHeaders(t *testing.T) {
	v := testVerifier(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cf-Access-Authenticated-User-Email", "alice@example.com")
	r.Header.Set("X-Forwarded-Email", "alice@example.com")
	r.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: signRS256(testKey, goodHeader(), goodClaims())})
	if _, err := v.Verify(r); !errors.Is(err, ErrNoToken) {
		t.Fatalf("error = %v, want ErrNoToken", err)
	}
}

func TestVerifyRejectsRepeatedHeader(t *testing.T) {
	v := testVerifier(t)
	r := reqWith(signRS256(testKey, goodHeader(), goodClaims()))
	r.Header.Add(Header, signRS256(testKey, goodHeader(), goodClaims()))
	if _, err := v.Verify(r); !errors.Is(err, ErrMalformed) {
		t.Fatalf("error = %v, want ErrMalformed", err)
	}
}

func TestVerifyRejectsWeakKey(t *testing.T) {
	weak := mustKey(1024)
	v, err := NewVerifier(Config{
		Issuer: testIssuer, Audience: testAud,
		Keys:    StaticKeys{testKid: &weak.PublicKey},
		Tenants: mapLookup{"alice@example.com": "alice"},
		Now:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(reqWith(signRS256(weak, goodHeader(), goodClaims()))); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("error = %v, want ErrUnknownKey", err)
	}
}

// A failing tenant map must refuse everyone, including mapped users.
func TestVerifyFailsClosedOnTenantMapError(t *testing.T) {
	broken := errors.New("map unreadable")
	v, err := NewVerifier(Config{
		Issuer: testIssuer, Audience: testAud,
		Keys:    StaticKeys{testKid: &testKey.PublicKey},
		Tenants: lookupFunc(func(string) (string, error) { return "alice", broken }),
		Now:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), goodClaims())))
	if !errors.Is(err, broken) || id != (Identity{}) {
		t.Fatalf("got %+v, %v", id, err)
	}
}

// A lookup that returns a name no project could have is refused too.
func TestVerifyRejectsInvalidProjectFromLookup(t *testing.T) {
	for _, p := range []string{"", "default", "../alice", "Alice", "lxcui-canary-a"} {
		v, err := NewVerifier(Config{
			Issuer: testIssuer, Audience: testAud,
			Keys:    StaticKeys{testKid: &testKey.PublicKey},
			Tenants: lookupFunc(func(string) (string, error) { return p, nil }),
			Now:     func() time.Time { return testNow },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(reqWith(signRS256(testKey, goodHeader(), goodClaims()))); !errors.Is(err, ErrNoTenant) {
			t.Errorf("project %q: error = %v, want ErrNoTenant", p, err)
		}
	}
}

type lookupFunc func(string) (string, error)

func (f lookupFunc) Project(e string) (string, error) { return f(e) }

func TestNewVerifierRequiresEverything(t *testing.T) {
	ok := Config{Issuer: testIssuer, Audience: testAud, Keys: StaticKeys{}, Tenants: mapLookup{}}
	if _, err := NewVerifier(ok); err != nil {
		t.Fatalf("complete config refused: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"no issuer":       func(c *Config) { c.Issuer = "" },
		"http issuer":     func(c *Config) { c.Issuer = "http://team.cloudflareaccess.com" },
		"issuer has path": func(c *Config) { c.Issuer = testIssuer + "/x" },
		"no audience":     func(c *Config) { c.Audience = "" },
		"no keys":         func(c *Config) { c.Keys = nil },
		"no tenants":      func(c *Config) { c.Tenants = nil },
	} {
		c := ok
		mut(&c)
		if _, err := NewVerifier(c); err == nil {
			t.Errorf("%s: NewVerifier accepted an incomplete config", name)
		}
	}
}

var _ = context.Background
