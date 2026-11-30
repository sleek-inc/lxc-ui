// Package identity turns a request into a verified Identity, or refuses it.
//
// The only input it trusts is the Cf-Access-Jwt-Assertion header: a JWT that
// Cloudflare Access signs for every request it lets through. The signature,
// issuer, audience and expiry are checked on every request, and the email in
// the token must map to exactly one project. Every failure is an error, and
// callers answer every error with 403. There is no fallback path.
//
// Identity has no exported fields and no constructor outside this package, so
// code elsewhere can only hold one that Verify returned.
package identity

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/names"
)

// Header is the request header Cloudflare Access sets. No other header and no
// cookie is ever read for identity.
const Header = "Cf-Access-Jwt-Assertion"

const (
	maxTokenLen = 8 << 10
	minKeyBits  = 2048
	// clockSkew is tolerated for nbf and iat only. exp gets none.
	clockSkew = time.Minute
)

var (
	ErrNoToken     = errors.New("no Access token on the request")
	ErrMalformed   = errors.New("malformed Access token")
	ErrAlgorithm   = errors.New("Access token is not RS256")
	ErrUnknownKey  = errors.New("Access token is signed by a key that is not in the team's key set")
	ErrSignature   = errors.New("Access token signature does not verify")
	ErrIssuer      = errors.New("Access token has the wrong issuer")
	ErrAudience    = errors.New("Access token is for another application")
	ErrExpired     = errors.New("Access token has expired or has no expiry")
	ErrNotYetValid = errors.New("Access token is not valid yet")
	ErrNoEmail     = errors.New("Access token carries no usable email")
	ErrNoTenant    = errors.New("email is not mapped to a project")
	ErrTenantMap   = errors.New("tenant map is unusable")
)

// Identity is a verified person and the one project they may act in.
// The zero value is not a valid identity.
type Identity struct {
	email   string
	project string
}

// Email is the address Cloudflare Access authenticated, lowercased.
func (i Identity) Email() string { return i.email }

// Project is the single project the email maps to.
func (i Identity) Project() string { return i.project }

// KeySource returns the public key for a key id, or an error wrapping
// ErrUnknownKey.
type KeySource interface {
	Key(ctx context.Context, kid string) (*rsa.PublicKey, error)
}

// ProjectLookup maps a normalised email to its project. It returns
// ErrNoTenant when the email has none.
type ProjectLookup interface {
	Project(email string) (string, error)
}

// StaticKeys is a fixed key set, for tests and for nothing else.
type StaticKeys map[string]*rsa.PublicKey

func (s StaticKeys) Key(_ context.Context, kid string) (*rsa.PublicKey, error) {
	if k, ok := s[kid]; ok && kid != "" {
		return k, nil
	}
	return nil, ErrUnknownKey
}

// Config is everything a Verifier needs. All of Issuer, Audience, Keys and
// Tenants are required.
type Config struct {
	Issuer   string // https://TEAM.cloudflareaccess.com, no trailing slash
	Audience string // the Access application's AUD tag
	Keys     KeySource
	Tenants  ProjectLookup
	Now      func() time.Time // defaults to time.Now
}

// Verifier checks requests against one Access application.
type Verifier struct {
	cfg Config
}

// NewVerifier refuses to build a verifier that could not fail closed.
func NewVerifier(cfg Config) (*Verifier, error) {
	if err := CheckIssuer(cfg.Issuer); err != nil {
		return nil, err
	}
	if cfg.Audience == "" {
		return nil, errors.New("identity: audience is required")
	}
	if cfg.Keys == nil {
		return nil, errors.New("identity: key source is required")
	}
	if cfg.Tenants == nil {
		return nil, errors.New("identity: tenant lookup is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{cfg: cfg}, nil
}

// CheckIssuer accepts only a bare https origin.
func CheckIssuer(iss string) error {
	u, err := url.Parse(iss)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("identity: issuer must look like https://TEAM.cloudflareaccess.com, got %q", iss)
	}
	return nil
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type claims struct {
	Iss   string   `json:"iss"`
	Aud   audience `json:"aud"`
	Email string   `json:"email"`
	Exp   *float64 `json:"exp"`
	Nbf   *float64 `json:"nbf"`
	Iat   *float64 `json:"iat"`
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

func decodeSegment(s string) ([]byte, error) {
	// RawURLEncoding refuses padding, which a compact JWT never carries.
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// Verify returns the identity behind r, or an error. On error the returned
// Identity is the zero value.
func (v *Verifier) Verify(r *http.Request) (Identity, error) {
	vals := r.Header.Values(Header)
	if len(vals) == 0 || (len(vals) == 1 && vals[0] == "") {
		return Identity{}, ErrNoToken
	}
	if len(vals) != 1 {
		return Identity{}, fmt.Errorf("%w: header sent %d times", ErrMalformed, len(vals))
	}
	token := vals[0]
	if len(token) > maxTokenLen {
		return Identity{}, fmt.Errorf("%w: too long", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, fmt.Errorf("%w: %d segments", ErrMalformed, len(parts))
	}
	hb, err := decodeSegment(parts[0])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: header encoding", ErrMalformed)
	}
	pb, err := decodeSegment(parts[1])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return Identity{}, fmt.Errorf("%w: header", ErrMalformed)
	}
	// The algorithm is fixed here and never taken from the token: a token that
	// names anything but RS256 is refused before any key is looked up.
	if h.Alg != "RS256" {
		return Identity{}, fmt.Errorf("%w: alg %q", ErrAlgorithm, h.Alg)
	}
	if h.Kid == "" {
		return Identity{}, fmt.Errorf("%w: no kid", ErrUnknownKey)
	}
	key, err := v.cfg.Keys.Key(r.Context(), h.Kid)
	if err != nil {
		if !errors.Is(err, ErrUnknownKey) {
			err = fmt.Errorf("%w: %v", ErrUnknownKey, err)
		}
		return Identity{}, err
	}
	if key == nil || key.N == nil || key.N.BitLen() < minKeyBits {
		return Identity{}, fmt.Errorf("%w: key %q is too weak", ErrUnknownKey, h.Kid)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return Identity{}, ErrSignature
	}

	// Only now is the payload trusted enough to parse.
	var c claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return Identity{}, fmt.Errorf("%w: claims", ErrMalformed)
	}
	if c.Iss != v.cfg.Issuer {
		return Identity{}, ErrIssuer
	}
	audOK := false
	for _, a := range c.Aud {
		if a == v.cfg.Audience {
			audOK = true
		}
	}
	if !audOK {
		return Identity{}, ErrAudience
	}
	now := v.cfg.Now()
	if c.Exp == nil || !now.Before(unix(*c.Exp)) {
		return Identity{}, ErrExpired
	}
	if c.Nbf != nil && now.Add(clockSkew).Before(unix(*c.Nbf)) {
		return Identity{}, ErrNotYetValid
	}
	if c.Iat != nil && now.Add(clockSkew).Before(unix(*c.Iat)) {
		return Identity{}, ErrNotYetValid
	}
	email, err := names.NormalizeEmail(c.Email)
	if err != nil {
		return Identity{}, ErrNoEmail
	}
	project, err := v.cfg.Tenants.Project(email)
	if err != nil {
		return Identity{}, err
	}
	if names.Project(project) != nil {
		return Identity{}, fmt.Errorf("%w: lookup returned an invalid project name", ErrNoTenant)
	}
	return Identity{email: email, project: project}, nil
}

func unix(sec float64) time.Time {
	return time.Unix(int64(sec), 0)
}
