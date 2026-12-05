package release

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func manifest(tag string) []byte {
	return []byte(strings.Repeat("a", 64) + "  lxc-ui_linux_amd64\n" + TagSum(tag) + "  " + TagEntry + "\n" + strings.Repeat("b", 64) + "  kit/x\n")
}

func signer(t *testing.T) *Signer {
	t.Helper()
	s, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTrustedKeysParse(t *testing.T) {
	keys := Trusted()
	if len(keys) == 0 {
		t.Fatal("no trusted key")
	}
	m, e := keys[0].Raw()
	if len(m) != 2592 || len(e) != 32 {
		t.Fatalf("raw sizes %d and %d", len(m), len(e))
	}
}

func TestSignAndVerify(t *testing.T) {
	s := signer(t)
	keys := []Key{s.Key()}
	sums := manifest("v0.3.0")
	m, e, err := s.Sign(sums)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 4627 || len(e) != 64 {
		t.Fatalf("signature sizes %d and %d", len(m), len(e))
	}
	if err := Verify(keys, "v0.3.0", sums, m, e); err != nil {
		t.Fatal(err)
	}
	// A key rotation: the old key and the new key are both trusted.
	if err := Verify([]Key{signer(t).Key(), s.Key()}, "v0.3.0", sums, m, e); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	s, other := signer(t), signer(t)
	keys := []Key{s.Key()}
	sums := manifest("v0.3.0")
	m, e, _ := s.Sign(sums)
	om, oe, _ := other.Sign(sums)
	flip := func(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 1; return c }

	cases := map[string]struct {
		tag             string
		sums, msig, sig []byte
		unsigned        bool
	}{
		"edited manifest":              {"v0.3.0", flip(sums), m, e, true},
		"edited ML-DSA signature":      {"v0.3.0", sums, flip(m), e, true},
		"edited Ed25519 signature":     {"v0.3.0", sums, m, flip(e), true},
		"no ML-DSA signature":          {"v0.3.0", sums, nil, e, true},
		"no Ed25519 signature":         {"v0.3.0", sums, m, nil, true},
		"untrusted key":                {"v0.3.0", sums, om, oe, true},
		"halves from different keys":   {"v0.3.0", sums, m, oe, true},
		"older release under new tag":  {"v0.3.1", sums, m, e, false},
		"signed with an empty context": {"v0.3.0", sums, emptyContext(t, s, sums), e, true},
	}
	for name, c := range cases {
		err := Verify(keys, c.tag, c.sums, c.msig, c.sig)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if c.unsigned != errors.Is(err, ErrUnsigned) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func emptyContext(t *testing.T, s *Signer, sums []byte) []byte {
	sig, err := s.mldsa.Sign(nil, sums, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestTagLineMustAppearOnce(t *testing.T) {
	s := signer(t)
	for name, sums := range map[string][]byte{
		"missing":   []byte(strings.Repeat("a", 64) + "  lxc-ui_linux_amd64\n"),
		"twice":     append(manifest("v0.3.0"), []byte(TagSum("v0.3.0")+"  "+TagEntry+"\n")...),
		"two tags":  append(manifest("v0.3.0"), []byte(TagSum("v0.2.9")+"  "+TagEntry+"\n")...),
		"bare name": append(manifest("v0.3.0"), []byte("x  "+TagEntry+"\n")...),
	} {
		m, e, _ := s.Sign(sums)
		if err := Verify([]Key{s.Key()}, "v0.3.0", sums, m, e); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestSignerTextRoundTrip(t *testing.T) {
	s := signer(t)
	back, err := ParseSigner(s.MarshalText())
	if err != nil {
		t.Fatal(err)
	}
	if back.Key().Fingerprint() != s.Key().Fingerprint() {
		t.Fatal("key changed through its text form")
	}
	for _, bad := range []string{"", "lxc-ui-release-key-v1 AAAA", "other " + strings.TrimPrefix(string(s.MarshalText()), signerPrefix)} {
		if _, err := ParseSigner([]byte(bad)); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}

func TestTagSum(t *testing.T) {
	// printf 'v0.3.0\n' | sha256sum
	if got := TagSum("v0.3.0"); got != "e1aa68fa2f395e3ff04172a036157f0be07ca26e4cadd01eb721032754de6c71" {
		t.Fatal(got)
	}
}
