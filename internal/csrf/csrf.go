// Package csrf issues and checks form tokens.
//
// A token is "expiry.nonce.mac" where the MAC covers the expiry, the nonce and
// the identity it was issued to. It needs no cookie and no server-side state:
// the identity comes from the Access JWT on the same request, so a token
// lifted from one tenant's page is worthless on another tenant's request.
package csrf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// TTL is how long a rendered form stays submittable.
const TTL = 12 * time.Hour

const (
	// Field is the form field that carries the token.
	Field    = "csrf"
	maxToken = 256
)

// Protector signs tokens with one key.
type Protector struct {
	key []byte
	now func() time.Time
}

// New needs a key of at least 32 bytes.
func New(key []byte) (*Protector, error) {
	if len(key) < 32 {
		return nil, errors.New("csrf: key must be at least 32 bytes")
	}
	return &Protector{key: append([]byte(nil), key...), now: time.Now}, nil
}

// NewRandom makes a protector with a fresh key. Tokens die with the process,
// which costs a reload of an open form after a restart and nothing else.
func NewRandom() (*Protector, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return New(key)
}

func (p *Protector) mac(exp, nonce, email, project string) []byte {
	m := hmac.New(sha256.New, p.key)
	// Each field is length-prefixed so that no two different inputs produce
	// the same byte stream.
	for _, f := range []string{"lxc-ui-csrf-v1", exp, nonce, email, project} {
		m.Write([]byte(strconv.Itoa(len(f))))
		m.Write([]byte{':'})
		m.Write([]byte(f))
	}
	return m.Sum(nil)
}

// Token returns a new token for the identity.
func (p *Protector) Token(email, project string) string {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		panic("csrf: no entropy: " + err.Error())
	}
	exp := strconv.FormatInt(p.now().Add(TTL).Unix(), 10)
	nonce := base64.RawURLEncoding.EncodeToString(nb)
	return exp + "." + nonce + "." + base64.RawURLEncoding.EncodeToString(p.mac(exp, nonce, email, project))
}

// Valid reports whether token was issued to this identity and has not expired.
func (p *Protector) Valid(email, project, token string) bool {
	if email == "" || project == "" || len(token) == 0 || len(token) > maxToken {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return false
	}
	if !hmac.Equal(got, p.mac(parts[0], parts[1], email, project)) {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	return p.now().Before(time.Unix(exp, 0))
}
