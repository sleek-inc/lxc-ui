package release_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/release"
	"github.com/sleek-inc/lxc-ui/internal/release/releasetest"
)

func newSigner(t *testing.T) *release.Signer {
	t.Helper()
	s, err := release.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeyringSignAndVerify(t *testing.T) {
	root, k := releasetest.NewRoot(), newSigner(t).Key()
	signed := root.Keyring(1, k)
	ring, err := release.VerifyKeptKeyring([]release.RootKey{root.Key()}, signed.Raw, signed.SLHSig, signed.EdSig)
	if err != nil {
		t.Fatal(err)
	}
	if ring.Serial != 1 || len(ring.Keys) != 1 || ring.Keys[0].Fingerprint() != k.Fingerprint() {
		t.Fatalf("keyring %+v", ring)
	}
}

// Only the root's own Ed25519 signature over the exact bytes counts, and
// the SLH-DSA signature must be there at its size. Its contents are not
// checked: lxc-uictl cannot check SLH-DSA, and a kept keyring was checked
// by the tool that kept it (see release.VerifyKeptKeyring).
func TestKeyringRefusals(t *testing.T) {
	root, other := releasetest.NewRoot(), releasetest.NewRoot()
	signed := root.Keyring(1, newSigner(t).Key())
	raw, slh, ed := signed.Raw, signed.SLHSig, signed.EdSig
	roots := []release.RootKey{root.Key()}
	flip := func(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 1; return c }
	_, oEd := other.Sign(raw)
	cases := map[string]struct {
		roots        []release.RootKey
		raw, slh, ed []byte
	}{
		"other root":        {[]release.RootKey{other.Key()}, raw, slh, ed},
		"no root":           {nil, raw, slh, ed},
		"bad Ed25519 sig":   {roots, raw, slh, flip(ed)},
		"short SLH-DSA sig": {roots, raw, slh[:100], ed},
		"missing Ed25519":   {roots, raw, slh, nil},
		"edited keyring":    {roots, bytes.Replace(raw, []byte("serial 1"), []byte("serial 9"), 1), slh, ed},
		"missing SLH-DSA":   {roots, raw, nil, ed},
		"long SLH-DSA sig":  {roots, raw, append(bytes.Clone(slh), 0), ed},
		"other root's Ed":   {roots, raw, slh, oEd},
	}
	for name, c := range cases {
		if _, err := release.VerifyKeptKeyring(c.roots, c.raw, c.slh, c.ed); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := release.VerifyKeptKeyring([]release.RootKey{other.Key(), root.Key()}, raw, slh, ed); err != nil {
		t.Errorf("second root refused: %v", err)
	}
}

func TestKeyringParseStrict(t *testing.T) {
	k := newSigner(t).Key()
	raw, err := release.MarshalKeyring(1, []release.Key{k})
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	keyLine := good[strings.Index(good, "key "):]
	bad := map[string]string{
		"no trailing newline": strings.TrimSuffix(good, "\n"),
		"wrong header":        strings.Replace(good, "keyring v1", "keyring v2", 1),
		"serial zero":         strings.Replace(good, "serial 1", "serial 0", 1),
		"serial leading zero": strings.Replace(good, "serial 1", "serial 01", 1),
		"serial missing":      strings.Replace(good, "serial 1\n", "", 1),
		"no key":              "sleek-inc release keyring v1\nserial 1\n",
		"duplicate key":       good + keyLine,
		"wrong fingerprint":   strings.Replace(good, k.Fingerprint(), strings.Repeat("0", 32), 1),
		"extra field":         strings.TrimSuffix(good, "\n") + " extra\n",
		"blank line":          good + "\n",
		"crlf":                strings.ReplaceAll(good, "\n", "\r\n"),
	}
	for name, raw := range bad {
		if _, _, err := release.ParseKeyring([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := release.MarshalKeyring(0, []release.Key{k}); err == nil {
		t.Error("serial 0 marshalled")
	}
	if _, err := release.MarshalKeyring(2, nil); err == nil {
		t.Error("empty keyring marshalled")
	}
	if _, err := release.MarshalKeyring(2, []release.Key{k, k}); err == nil {
		t.Error("duplicate key marshalled")
	}
}

func TestNewest(t *testing.T) {
	a := &release.Keyring{Serial: 1, Raw: []byte("a")}
	b := &release.Keyring{Serial: 2, Raw: []byte("b")}
	if r, err := release.Newest(nil, a, b, nil); err != nil || r != b {
		t.Fatalf("got %v, %v", r, err)
	}
	if r, err := release.Newest(b, a); err != nil || r != b {
		t.Fatalf("got %v, %v", r, err)
	}
	if _, err := release.Newest(b, &release.Keyring{Serial: 2, Raw: []byte("other")}); err == nil {
		t.Error("two keyrings with one serial accepted")
	}
	if r, err := release.Newest(b, &release.Keyring{Serial: 2, Raw: []byte("b")}); err != nil || r.Serial != 2 {
		t.Errorf("the same keyring twice refused: %v", err)
	}
	if _, err := release.Newest(nil); err == nil {
		t.Error("no keyring accepted")
	}
}

func TestRootKeySizes(t *testing.T) {
	k := releasetest.NewRoot().Key()
	if _, err := release.ParseRootKey(k.SLH[:63], k.Ed25519); err == nil {
		t.Error("short SLH-DSA key parsed")
	}
	if _, err := release.ParseRootKey(k.SLH, k.Ed25519[:31]); err == nil {
		t.Error("short Ed25519 key parsed")
	}
	if len(k.Fingerprint()) != 32 {
		t.Errorf("fingerprint %q", k.Fingerprint())
	}
}

// A build either has no root, and trusts the first release key pair, or
// has a root and a keyring it signed, and trusts that keyring's keys.
func TestBuiltInTrust(t *testing.T) {
	roots, err := release.EmbeddedRoots()
	if err != nil {
		t.Fatal(err)
	}
	ring, err := release.EmbeddedKeyring()
	if err != nil {
		t.Fatal(err)
	}
	keys := release.Trusted()
	if roots == nil {
		if ring != nil || len(keys) != 1 {
			t.Fatalf("no root, but keyring %v and %d keys", ring, len(keys))
		}
		return
	}
	if ring == nil || len(keys) != len(ring.Keys) {
		t.Fatal("a root is built in but Trusted does not follow its keyring")
	}
}
