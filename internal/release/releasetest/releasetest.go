// Package releasetest gives tests a root.
//
// Go has no SLH-DSA and LXC UI takes no third-party module, so a test root
// signs with a stand-in for SLH-DSA: a SHA-256 over key, context and
// message, repeated to the size of a real signature. lxc-uictl never checks
// SLH-DSA itself (release.VerifyKeptKeyring), so the stand-in only has to
// have the right size. Ed25519 is real. The real SLH-DSA signatures are
// tested with OpenSSL by scripts/root-ceremony.sh and by the distro.
package releasetest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"

	"github.com/sleek-inc/lxc-ui/internal/release"
)

func fakeSig(pub, msg, context []byte) []byte {
	h := sha256.New()
	for _, b := range [][]byte{pub, {0}, context, {0}, msg} {
		h.Write(b)
	}
	return bytes.Repeat(h.Sum(nil), release.SLHSignatureSize/32+1)[:release.SLHSignatureSize]
}

// Root is a test root: a random stand-in SLH-DSA key and a real Ed25519 key.
type Root struct {
	slh []byte
	ed  ed25519.PrivateKey
}

// NewRoot makes a test root.
func NewRoot() *Root {
	slh := make([]byte, release.SLHPublicKeySize)
	rand.Read(slh)
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return &Root{slh: slh, ed: ed}
}

// Key is the root's public half.
func (r *Root) Key() release.RootKey {
	k, err := release.ParseRootKey(r.slh, r.ed.Public().(ed25519.PublicKey))
	if err != nil {
		panic(err)
	}
	return k
}

// Sign signs raw as the root would.
func (r *Root) Sign(raw []byte) (slhSig, edSig []byte) {
	return fakeSig(r.slh, raw, []byte(release.KeyringContext)), ed25519.Sign(r.ed, raw)
}

// Keyring marshals and signs a keyring.
func (r *Root) Keyring(serial uint64, keys ...release.Key) *release.Keyring {
	raw, err := release.MarshalKeyring(serial, keys)
	if err != nil {
		panic(err)
	}
	s, e := r.Sign(raw)
	return &release.Keyring{Serial: serial, Keys: keys, Raw: raw, SLHSig: s, EdSig: e}
}
