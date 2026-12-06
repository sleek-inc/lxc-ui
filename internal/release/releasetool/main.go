// Command releasetool makes the release signing key, signs a release, and
// verifies one. It is a build tool and is never installed on a machine.
//
//	go run ./internal/release/releasetool keygen DIR
//	    writes DIR/signing-key (mode 0600) and the two public keys
//	LXCUI_RELEASE_SIGNING_KEY=... go run ./internal/release/releasetool sign vX.Y.Z DIR
//	    signs DIR/SHA256SUMS, then verifies the result with the keys built
//	    into lxc-uictl, so a secret that does not match them fails here.
//	    sign --test-key skips that last check; the test suites sign with
//	    throwaway keys
//	go run ./internal/release/releasetool verify vX.Y.Z DIR
//	    checks both signatures, the tag line, and every asset in DIR that
//	    the manifest names
//
// The root key (root.go) is made, and signs, offline with OpenSSL
// (scripts/root-ceremony.sh, docs/root-key.md). releasetool only handles
// public material:
//
//	releasetool keyring-new DIR SERIAL KEYDIR...
//	    writes DIR/KEYRING, unsigned, listing the release key pair in each
//	    KEYDIR (release-mldsa87.pub, release-ed25519.pub). SERIAL must be
//	    above the serial of a KEYRING already in DIR.
//	releasetool keyring-verify DIR
//	    checks DIR/KEYRING's Ed25519 root signature, the size of its SLH-DSA
//	    one and its form, under the root public keys in DIR, and that the
//	    root is the one built in. It cannot check SLH-DSA (no third-party
//	    module, no commands): scripts/root-ceremony.sh verify does, with
//	    OpenSSL 3.5 or newer
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/sleek-inc/lxc-ui/internal/release"
)

var tagRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "releasetool:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "keygen":
		return keygen(args[1])
	case len(args) == 3 && args[0] == "sign" && tagRE.MatchString(args[1]):
		return sign(args[1], args[2], true)
	case len(args) == 4 && args[0] == "sign" && args[1] == "--test-key" && tagRE.MatchString(args[2]):
		return sign(args[2], args[3], false)
	case len(args) == 3 && args[0] == "verify" && tagRE.MatchString(args[1]):
		return verify(args[1], args[2])
	case len(args) >= 4 && args[0] == "keyring-new":
		return keyringNew(args[1], args[2], args[3:])
	case len(args) == 2 && args[0] == "keyring-verify":
		return keyringVerify(args[1])
	}
	return errors.New("usage: releasetool keygen DIR | sign [--test-key] vX.Y.Z DIR | verify vX.Y.Z DIR |\n" +
		"       keyring-new DIR SERIAL KEYDIR... | keyring-verify DIR")
}

func keygen(dir string) error {
	keyPath := filepath.Join(dir, "signing-key")
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("%s exists; refusing to replace a signing key", keyPath)
	}
	s, err := release.GenerateSigner()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(s.MarshalText()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	m, e := s.Key().Raw()
	if err := os.WriteFile(filepath.Join(dir, release.MLDSAPubName), m, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, release.EdPubName), e, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (secret) and the public keys %s, %s\nfingerprint %s\n", keyPath, release.MLDSAPubName, release.EdPubName, s.Key().Fingerprint())
	return nil
}

func sign(tag, dir string, trusted bool) error {
	s, err := release.ParseSigner([]byte(os.Getenv("LXCUI_RELEASE_SIGNING_KEY")))
	if err != nil {
		return fmt.Errorf("LXCUI_RELEASE_SIGNING_KEY: %w", err)
	}
	sums, err := os.ReadFile(filepath.Join(dir, release.SumsName))
	if err != nil {
		return err
	}
	m, e, err := s.Sign(sums)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, release.MLDSASigName), m, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, release.EdSigName), e, 0o644); err != nil {
		return err
	}
	keys := release.Trusted()
	if !trusted {
		keys = []release.Key{s.Key()}
	}
	if err := release.Verify(keys, tag, sums, m, e); err != nil {
		return fmt.Errorf("the new signatures do not verify with the keys built into lxc-uictl (key %s): %w", s.Key().Fingerprint(), err)
	}
	fmt.Printf("signed %s with key %s\n", tag, s.Key().Fingerprint())
	return nil
}

func verify(tag, dir string) error {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	sums, err := read(release.SumsName)
	if err != nil {
		return err
	}
	m, err := read(release.MLDSASigName)
	if err != nil {
		return err
	}
	e, err := read(release.EdSigName)
	if err != nil {
		return err
	}
	if err := release.Verify(release.Trusted(), tag, sums, m, e); err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		want, name, ok := strings.Cut(line, "  ")
		if !ok || strings.Contains(name, "/") || name == release.TagEntry {
			continue // kit files are inside the archive
		}
		data, err := read(name)
		if err != nil {
			return fmt.Errorf("%s: %s is missing: %w", tag, name, err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			return fmt.Errorf("%s: %s does not match the manifest", tag, name)
		}
		checked++
	}
	fmt.Printf("%s: signatures, tag line and %d assets verified\n", tag, checked)
	return nil
}

// dirRoot reads the root public keys in dir.
func dirRoot(dir string) (release.RootKey, error) {
	sp, err1 := os.ReadFile(filepath.Join(dir, release.RootSLHPubName))
	ep, err2 := os.ReadFile(filepath.Join(dir, release.RootEdPubName))
	if err := errors.Join(err1, err2); err != nil {
		return release.RootKey{}, err
	}
	return release.ParseRootKey(sp, ep)
}

func keyringNew(dir, serialArg string, keyDirs []string) error {
	serial, err := strconv.ParseUint(serialArg, 10, 64)
	if err != nil || serial < 1 {
		return fmt.Errorf("serial %q is not a number from 1 up", serialArg)
	}
	path := filepath.Join(dir, release.KeyringName)
	if prev, err := os.ReadFile(path); err == nil {
		ps, _, err := release.ParseKeyring(prev)
		if err != nil {
			return fmt.Errorf("the keyring already in %s does not parse: %w", dir, err)
		}
		if serial <= ps {
			return fmt.Errorf("serial %d is not above the current keyring's serial %d", serial, ps)
		}
	}
	var keys []release.Key
	for _, kd := range keyDirs {
		m, err1 := os.ReadFile(filepath.Join(kd, release.MLDSAPubName))
		e, err2 := os.ReadFile(filepath.Join(kd, release.EdPubName))
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		k, err := release.ParseKey(m, e)
		if err != nil {
			return fmt.Errorf("%s: %w", kd, err)
		}
		keys = append(keys, k)
	}
	raw, err := release.MarshalKeyring(serial, keys)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// The old signatures do not cover the new keyring.
	for _, name := range []string{release.KeyringSLHSigName, release.KeyringEdSigName} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s, serial %d, unsigned, listing:\n", path, serial)
	for _, k := range keys {
		fmt.Printf("  %s\n", k.Fingerprint())
	}
	fmt.Println("sign it offline with scripts/root-ceremony.sh sign (docs/root-key.md)")
	return nil
}

func keyringVerify(dir string) error {
	pub, err := dirRoot(dir)
	if err != nil {
		return err
	}
	raw, err1 := os.ReadFile(filepath.Join(dir, release.KeyringName))
	sp, err2 := os.ReadFile(filepath.Join(dir, release.KeyringSLHSigName))
	ep, err3 := os.ReadFile(filepath.Join(dir, release.KeyringEdSigName))
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	ring, err := release.VerifyKeptKeyring([]release.RootKey{pub}, raw, sp, ep)
	if err != nil {
		return err
	}
	fmt.Printf("keyring serial %d, Ed25519 signature verified under root %s (check SLH-DSA with scripts/root-ceremony.sh verify), lists:\n", ring.Serial, pub.Fingerprint())
	for _, k := range ring.Keys {
		fmt.Printf("  %s\n", k.Fingerprint())
	}
	built, err := release.EmbeddedRoots()
	if err != nil {
		return err
	}
	switch {
	case built == nil:
		fmt.Println("this build has no root built in")
	case built[0].Fingerprint() != pub.Fingerprint():
		return fmt.Errorf("the root in this folder (%s) is not the root built into this build (%s)", pub.Fingerprint(), built[0].Fingerprint())
	default:
		fmt.Println("the root matches the root built into this build")
	}
	return nil
}
