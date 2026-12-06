// Package release signs and verifies a release manifest (SHA256SUMS).
//
// A release carries two detached signatures over the exact bytes of
// SHA256SUMS, and both must verify under the same trusted key pair:
//
//	SHA256SUMS.mldsa87.sig  ML-DSA-87 (FIPS 204, pure, context ContextString), 4627 bytes, raw
//	SHA256SUMS.ed25519.sig  Ed25519 (RFC 8032, pure), 64 bytes, raw
//
// ML-DSA is the post-quantum half; Ed25519 keeps the release safe should a
// flaw turn up in ML-DSA. SHA256SUMS also holds the line
//
//	<sha256 of "vX.Y.Z\n">  release
//
// which ties the signed manifest to its tag: an older release, validly
// signed, cannot be served under a newer tag. The format is described for
// other implementers in docs/release-interface.md.
package release

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// File names inside a release, and the ML-DSA context string.
const (
	SumsName      = "SHA256SUMS"
	MLDSASigName  = "SHA256SUMS.mldsa87.sig"
	EdSigName     = "SHA256SUMS.ed25519.sig"
	MLDSAPubName  = "release-mldsa87.pub"
	EdPubName     = "release-ed25519.pub"
	TagEntry      = "release"
	ContextString = "sleek-inc/release/v1"
)

// keyFS holds the built-in public keys, in their raw encodings:
//
//	release-mldsa87.pub, release-ed25519.pub  the first release key pair:
//	    2592 bytes of ML-DSA-87 and 32 bytes of Ed25519 public key. The same
//	    bytes are in install.sh and on the release site under keys/.
//	root-slhdsa-sha2-256s.pub, root-ed25519.pub, KEYRING and its two
//	    signatures: the offline root and the keyring it signed (root.go).
//
//go:embed keys
var keyFS embed.FS

// Key is one signing key pair's public half.
type Key struct {
	MLDSA   *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// ParseKey reads a key pair from its two raw encodings.
func ParseKey(mldsaRaw, edRaw []byte) (Key, error) {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaRaw)
	if err != nil {
		return Key{}, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	if len(edRaw) != ed25519.PublicKeySize {
		return Key{}, fmt.Errorf("Ed25519 public key is %d bytes, want %d", len(edRaw), ed25519.PublicKeySize)
	}
	return Key{MLDSA: pk, Ed25519: ed25519.PublicKey(bytes.Clone(edRaw))}, nil
}

// Raw is the key pair's two raw encodings.
func (k Key) Raw() (mldsaRaw, edRaw []byte) { return k.MLDSA.Bytes(), bytes.Clone(k.Ed25519) }

// Fingerprint names a key pair: the first 16 bytes of SHA-256 over both
// raw public keys, ML-DSA first, in hex.
func (k Key) Fingerprint() string {
	m, e := k.Raw()
	sum := sha256.Sum256(append(m, e...))
	return hex.EncodeToString(sum[:16])
}

// EmbeddedRoots returns the root keys built into this binary, or none if
// the build has no root.
func EmbeddedRoots() ([]RootKey, error) {
	s, err1 := keyFS.ReadFile("keys/" + RootSLHPubName)
	e, err2 := keyFS.ReadFile("keys/" + RootEdPubName)
	if err1 != nil && err2 != nil {
		return nil, nil
	}
	if err1 != nil || err2 != nil {
		return nil, errors.New("only half of the root key is built in")
	}
	r, err := ParseRootKey(s, e)
	if err != nil {
		return nil, err
	}
	return []RootKey{r}, nil
}

// EmbeddedKeyring returns the keyring built into this binary, or nil if the
// build has no root. A build with a root must carry a keyring signed by it.
// The keyring is part of the signed binary, so only its Ed25519 signature
// is checked here, to catch a build that mixed up files; its SLH-DSA
// signature is checked with OpenSSL before the release is cut
// (scripts/root-ceremony.sh verify, docs/root-key.md).
func EmbeddedKeyring() (*Keyring, error) {
	roots, err := EmbeddedRoots()
	if err != nil || roots == nil {
		return nil, err
	}
	raw, err1 := keyFS.ReadFile("keys/" + KeyringName)
	s, err2 := keyFS.ReadFile("keys/" + KeyringSLHSigName)
	e, err3 := keyFS.ReadFile("keys/" + KeyringEdSigName)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("the root key is built in but its signed keyring is not")
	}
	return VerifyKeptKeyring(roots, raw, s, e)
}

// Trusted is the list of key pairs a release may be signed with, as built
// in: the keys of the built-in keyring when the build has a root, else the
// first release key pair. lxc-uictl upgrade goes further and takes the
// newest keyring it can find (internal/ctl/keyring.go). A key rotation
// adds the new pair to the keyring one release before signing with it.
func Trusted() []Key {
	ring, err := EmbeddedKeyring()
	if err != nil {
		panic("release: built-in keyring: " + err.Error())
	}
	if ring != nil {
		return ring.Keys
	}
	m, err1 := keyFS.ReadFile("keys/" + MLDSAPubName)
	e, err2 := keyFS.ReadFile("keys/" + EdPubName)
	if err1 != nil || err2 != nil {
		panic("release: no release key is built in")
	}
	k, err := ParseKey(m, e)
	if err != nil {
		panic("release: embedded key: " + err.Error())
	}
	return []Key{k}
}

// TagSum is the SHA-256, in hex, that the "release" line of a tag's
// manifest carries.
func TagSum(tag string) string {
	sum := sha256.Sum256([]byte(tag + "\n"))
	return hex.EncodeToString(sum[:])
}

// ErrUnsigned is returned when no trusted key verifies both signatures.
var ErrUnsigned = errors.New("the release manifest is not signed by a trusted release key")

// Verify checks that sums is the manifest of tag, signed by one of keys.
// Both signatures must verify under the same key pair.
func Verify(keys []Key, tag string, sums, mldsaSig, edSig []byte) error {
	signed := false
	for _, k := range keys {
		if mldsa.Verify(k.MLDSA, sums, mldsaSig, &mldsa.Options{Context: ContextString}) == nil &&
			ed25519.Verify(k.Ed25519, sums, edSig) {
			signed = true
			break
		}
	}
	if !signed {
		return ErrUnsigned
	}
	want := TagSum(tag) + "  " + TagEntry
	sc := bufio.NewScanner(bytes.NewReader(sums))
	found := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasSuffix(line, "  "+TagEntry) {
			if line != want {
				return fmt.Errorf("the signed release manifest is not the manifest of %s", tag)
			}
			found++
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if found != 1 {
		return fmt.Errorf("the signed release manifest does not name its release tag exactly once")
	}
	return nil
}

// Signer holds a release signing key pair. Its text form is
//
//	lxc-ui-release-key-v1 <base64 of the 32-byte ML-DSA-87 seed and the 32-byte Ed25519 seed>
//
// and lives only in the release workflow's secret.
type Signer struct {
	mldsa *mldsa.PrivateKey
	ed    ed25519.PrivateKey
}

const signerPrefix = "lxc-ui-release-key-v1 "

// GenerateSigner makes a new key pair from the system's randomness.
func GenerateSigner() (*Signer, error) {
	m, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	return &Signer{mldsa: m, ed: ed}, nil
}

// ParseSigner reads a signer from its text form.
func ParseSigner(text []byte) (*Signer, error) {
	s := strings.TrimSpace(string(text))
	if !strings.HasPrefix(s, signerPrefix) {
		return nil, errors.New("not an lxc-ui release signing key")
	}
	seeds, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, signerPrefix))
	if err != nil || len(seeds) != mldsa.PrivateKeySize+ed25519.SeedSize {
		return nil, errors.New("the release signing key is malformed")
	}
	m, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seeds[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	return &Signer{mldsa: m, ed: ed25519.NewKeyFromSeed(seeds[mldsa.PrivateKeySize:])}, nil
}

// MarshalText is the signer's text form, with a trailing newline.
func (s *Signer) MarshalText() []byte {
	seeds := append(s.mldsa.Bytes(), s.ed.Seed()...)
	return []byte(signerPrefix + base64.StdEncoding.EncodeToString(seeds) + "\n")
}

// Key is the signer's public half.
func (s *Signer) Key() Key {
	return Key{MLDSA: s.mldsa.PublicKey(), Ed25519: s.ed.Public().(ed25519.PublicKey)}
}

// Sign signs a manifest with both halves.
func (s *Signer) Sign(sums []byte) (mldsaSig, edSig []byte, err error) {
	mldsaSig, err = s.mldsa.Sign(nil, sums, &mldsa.Options{Context: ContextString})
	if err != nil {
		return nil, nil, err
	}
	return mldsaSig, ed25519.Sign(s.ed, sums), nil
}
