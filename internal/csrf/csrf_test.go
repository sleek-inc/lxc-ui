package csrf

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func protector(t *testing.T, clock *time.Time) *Protector {
	t.Helper()
	p, err := New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return *clock }
	return p
}

func TestTokenRoundTrip(t *testing.T) {
	clock := now
	p := protector(t, &clock)
	tok := p.Token("alice@example.com", "alice")
	if !p.Valid("alice@example.com", "alice", tok) {
		t.Fatal("fresh token refused")
	}
	if p.Token("alice@example.com", "alice") == tok {
		t.Fatal("two tokens are identical; the nonce is not random")
	}
}

func TestTokenIsBoundToIdentity(t *testing.T) {
	clock := now
	p := protector(t, &clock)
	tok := p.Token("alice@example.com", "alice")
	for _, c := range [][2]string{
		{"bob@example.com", "bob"},
		{"bob@example.com", "alice"},
		{"alice@example.com", "bob"},
		{"", ""},
		{"alice@example.com|alice", ""},
		{"alice@example.com", "alice|x"},
	} {
		if p.Valid(c[0], c[1], tok) {
			t.Errorf("alice's token accepted for %q/%q", c[0], c[1])
		}
	}
}

func TestTokenExpires(t *testing.T) {
	clock := now
	p := protector(t, &clock)
	tok := p.Token("alice@example.com", "alice")
	clock = now.Add(TTL - time.Second)
	if !p.Valid("alice@example.com", "alice", tok) {
		t.Fatal("token refused before its expiry")
	}
	clock = now.Add(TTL + time.Second)
	if p.Valid("alice@example.com", "alice", tok) {
		t.Fatal("token accepted after its expiry")
	}
}

func TestTokenRejectsForgeries(t *testing.T) {
	clock := now
	p := protector(t, &clock)
	tok := p.Token("alice@example.com", "alice")
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	other, _ := New([]byte("another-key-another-key-another-"))
	other.now = p.now
	bad := []string{
		"", "x", "..", "a.b.c",
		parts[0] + "." + parts[1],
		parts[0] + "." + parts[1] + ".",
		parts[0] + "." + parts[1] + "." + parts[2] + "A",
		"99999999999." + parts[1] + "." + parts[2],       // expiry pushed out
		parts[0] + ".AAAAAAAAAAAAAAAAAAAAAA." + parts[2], // nonce swapped
		other.Token("alice@example.com", "alice"),        // signed with another key
		tok + "." + tok,
		strings.Repeat("A", 5000),
	}
	for _, b := range bad {
		if p.Valid("alice@example.com", "alice", b) {
			t.Errorf("forged token accepted: %q", b)
		}
	}
}

func TestNewRequiresALongKey(t *testing.T) {
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
	p, err := NewRandom()
	if err != nil || p == nil {
		t.Fatal(err)
	}
	q, _ := NewRandom()
	if q.Valid("a@b.co", "a", p.Token("a@b.co", "a")) {
		t.Fatal("two random protectors share a key")
	}
}
