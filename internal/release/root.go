package release

// The root key and the keyring.
//
// The root is an offline key pair, kept off every machine that builds or
// runs LXC UI: SLH-DSA-SHA2-256s (FIPS 205, hash-based, so it does not rest
// on the lattice problems behind ML-DSA) and Ed25519. It signs one file, the
// keyring, which lists the release key pairs that may sign releases:
//
//	sleek-inc release keyring v1
//	serial 1
//	key e19ac144155558a3adb329faaf2143ae <base64 ML-DSA-87 key> <base64 Ed25519 key>
//
// Both root signatures must verify:
//
//	KEYRING.slhdsa.sig   SLH-DSA-SHA2-256s (pure, context KeyringContext), 29792 bytes, raw
//	KEYRING.ed25519.sig  Ed25519 (RFC 8032, pure), 64 bytes, raw
//
// The serial only goes up. A client keeps the highest keyring it has seen
// and never goes back to a lower serial, so a keyring that drops a leaked
// release key revokes it for good on every machine that has fetched it.
//
// Go's standard library has no SLH-DSA, and LXC UI neither embeds a
// third-party module nor runs commands, so lxc-uictl does not check SLH-DSA
// itself. The keyring built into a binary needs no check at run time: it is
// part of the signed release. A newer keyring reaches lxc-uictl only as the
// file kept in /var/lib/lxc-ui/keyring, which a system tool writes after
// checking both signatures with OpenSSL 3.5 or newer (on the LXC UI distro,
// lxcui-keyring). lxc-uictl checks that file's Ed25519 signature and its
// form, so a stray or damaged file is ignored, and trusts the directory as
// it trusts the rest of the root-owned system (VerifyKeptKeyring). The root
// is made, and signs, with OpenSSL on offline media (docs/root-key.md).

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// File names of the root's public keys and the keyring, and the SLH-DSA
// context string.
const (
	RootSLHPubName    = "root-slhdsa-sha2-256s.pub"
	RootEdPubName     = "root-ed25519.pub"
	KeyringName       = "KEYRING"
	KeyringSLHSigName = "KEYRING.slhdsa.sig"
	KeyringEdSigName  = "KEYRING.ed25519.sig"
	KeyringContext    = "sleek-inc/keyring/v1"
	keyringHeader     = "sleek-inc release keyring v1"
	// SLHPublicKeySize and SLHSignatureSize are those of SLH-DSA-SHA2-256s.
	SLHPublicKeySize = 64
	SLHSignatureSize = 29792
	// MaxKeyring bounds a keyring and its signatures when fetched.
	MaxKeyring = 256 << 10
)

// RootKey is the root's public half, in raw encodings.
type RootKey struct {
	SLH     []byte // SLH-DSA-SHA2-256s, 64 bytes
	Ed25519 ed25519.PublicKey
}

// ParseRootKey reads the root from its two raw encodings: 64 bytes of
// SLH-DSA-SHA2-256s public key and 32 bytes of Ed25519 public key.
func ParseRootKey(slhRaw, edRaw []byte) (RootKey, error) {
	if len(slhRaw) != SLHPublicKeySize {
		return RootKey{}, fmt.Errorf("SLH-DSA-SHA2-256s root key is %d bytes, want %d", len(slhRaw), SLHPublicKeySize)
	}
	if len(edRaw) != ed25519.PublicKeySize {
		return RootKey{}, fmt.Errorf("Ed25519 root key is %d bytes, want %d", len(edRaw), ed25519.PublicKeySize)
	}
	return RootKey{SLH: bytes.Clone(slhRaw), Ed25519: ed25519.PublicKey(bytes.Clone(edRaw))}, nil
}

// Fingerprint names the root: the first 16 bytes of SHA-256 over both raw
// public keys, SLH-DSA first, in hex.
func (k RootKey) Fingerprint() string {
	sum := sha256.Sum256(append(bytes.Clone(k.SLH), k.Ed25519...))
	return hex.EncodeToString(sum[:16])
}

// Keyring is a verified keyring.
type Keyring struct {
	Serial uint64
	Keys   []Key
	// Raw, SLHSig and EdSig are the signed file and its signatures,
	// exactly as verified, for keeping and passing on.
	Raw, SLHSig, EdSig []byte
}

// ErrKeyringUnsigned is returned when no root verifies the keyring.
var ErrKeyringUnsigned = errors.New("the keyring is not signed by the root key")

// MarshalKeyring writes a keyring's text. Serial must be at least 1 and
// keys must not be empty.
func MarshalKeyring(serial uint64, keys []Key) ([]byte, error) {
	if serial < 1 {
		return nil, errors.New("a keyring serial starts at 1")
	}
	if len(keys) == 0 {
		return nil, errors.New("a keyring lists at least one release key")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nserial %d\n", keyringHeader, serial)
	seen := map[string]bool{}
	for _, k := range keys {
		fp := k.Fingerprint()
		if seen[fp] {
			return nil, fmt.Errorf("release key %s is listed twice", fp)
		}
		seen[fp] = true
		m, e := k.Raw()
		fmt.Fprintf(&b, "key %s %s %s\n", fp, base64.StdEncoding.EncodeToString(m), base64.StdEncoding.EncodeToString(e))
	}
	return []byte(b.String()), nil
}

// ParseKeyring reads a keyring's text, strictly, without checking any
// signature: the header, one serial line, then one or more key lines whose
// fingerprints match their keys, each line ending in a newline, and nothing
// else.
func ParseKeyring(raw []byte) (uint64, []Key, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return 0, nil, errors.New("the keyring does not end with a newline")
	}
	if bytes.ContainsAny(raw, "\r\x00") {
		return 0, nil, errors.New("the keyring holds a carriage return or NUL")
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 8192), MaxKeyring)
	line := 0
	var serial uint64
	var keys []Key
	seen := map[string]bool{}
	for sc.Scan() {
		line++
		t := sc.Text()
		switch {
		case line == 1:
			if t != keyringHeader {
				return 0, nil, errors.New("not a sleek-inc release keyring, version 1")
			}
		case line == 2:
			v, ok := strings.CutPrefix(t, "serial ")
			n, err := strconv.ParseUint(v, 10, 64)
			if !ok || err != nil || n < 1 || strconv.FormatUint(n, 10) != v {
				return 0, nil, errors.New("keyring line 2 is not a serial")
			}
			serial = n
		default:
			f := strings.Split(t, " ")
			if len(f) != 4 || f[0] != "key" {
				return 0, nil, fmt.Errorf("keyring line %d is not a key line", line)
			}
			m, err1 := base64.StdEncoding.DecodeString(f[2])
			e, err2 := base64.StdEncoding.DecodeString(f[3])
			if err1 != nil || err2 != nil {
				return 0, nil, fmt.Errorf("keyring line %d: bad base64", line)
			}
			k, err := ParseKey(m, e)
			if err != nil {
				return 0, nil, fmt.Errorf("keyring line %d: %w", line, err)
			}
			if k.Fingerprint() != f[1] {
				return 0, nil, fmt.Errorf("keyring line %d: fingerprint %s does not match its key", line, f[1])
			}
			if seen[f[1]] {
				return 0, nil, fmt.Errorf("keyring lists release key %s twice", f[1])
			}
			seen[f[1]] = true
			keys = append(keys, k)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, nil, err
	}
	if serial == 0 {
		return 0, nil, errors.New("the keyring has no serial")
	}
	if len(keys) == 0 {
		return 0, nil, errors.New("the keyring lists no release key")
	}
	return serial, keys, nil
}

// VerifyKeptKeyring checks a keyring kept on this machine by a tool that
// has already checked both root signatures (see the package comment): the
// Ed25519 signature must verify under one of roots, the SLH-DSA signature
// must have the right size, and the text must parse. It does not check the
// SLH-DSA signature, so it must never be used on a keyring fetched from the
// network.
func VerifyKeptKeyring(roots []RootKey, raw, slhSig, edSig []byte) (*Keyring, error) {
	if len(slhSig) != SLHSignatureSize {
		return nil, ErrKeyringUnsigned
	}
	signed := false
	for _, r := range roots {
		if ed25519.Verify(r.Ed25519, raw, edSig) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, ErrKeyringUnsigned
	}
	serial, keys, err := ParseKeyring(raw)
	if err != nil {
		return nil, err
	}
	return &Keyring{Serial: serial, Keys: keys, Raw: bytes.Clone(raw), SLHSig: bytes.Clone(slhSig), EdSig: bytes.Clone(edSig)}, nil
}

// Newest returns the keyring with the highest serial, skipping nils. Two
// different keyrings with the same serial mean the root signed twice for one
// serial, which the ceremony never does: Newest refuses them.
func Newest(rings ...*Keyring) (*Keyring, error) {
	var best *Keyring
	for _, r := range rings {
		switch {
		case r == nil:
		case best == nil || r.Serial > best.Serial:
			best = r
		case r.Serial == best.Serial && !bytes.Equal(r.Raw, best.Raw):
			return nil, fmt.Errorf("two different keyrings carry serial %d", r.Serial)
		}
	}
	if best == nil {
		return nil, errors.New("no keyring")
	}
	return best, nil
}
