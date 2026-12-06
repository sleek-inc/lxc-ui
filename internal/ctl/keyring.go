package ctl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/sleek-inc/lxc-ui/internal/release"
)

// pathKeyring is where a system tool keeps the newest keyring it has
// verified, with its two root signatures. lxc-uictl only reads it: Go has no
// SLH-DSA, and lxc-uictl neither takes a third-party module nor runs
// commands, so the tool that fetches the keyring and checks its SLH-DSA
// signature with OpenSSL is the system's (on the LXC UI distro,
// lxcui-keyring). Where nothing writes it, the built-in keyring is used.
const pathKeyring = "/var/lib/lxc-ui/keyring"

// releaseKeys returns the key pairs a release manifest must be signed with.
//
// Without a root built in, they are e.ReleaseKeys. With one, they are the
// keys of the newer of two keyrings: the one built into this binary and the
// one kept in pathKeyring. A kept keyring counts only if its Ed25519 root
// signature verifies and it parses (release.VerifyKeptKeyring); a lower
// serial than the built-in one never wins, and two different keyrings with
// one serial are refused.
func (e *Env) releaseKeys() ([]release.Key, error) {
	if len(e.Roots) == 0 {
		if len(e.ReleaseKeys) == 0 {
			return nil, errors.New("no release key is trusted")
		}
		return e.ReleaseKeys, nil
	}
	kept, err := e.readKeyring(e.P(pathKeyring))
	if err != nil {
		fmt.Fprintf(e.Stderr, "warning: the keyring kept in %s is unusable and is ignored: %v\n", pathKeyring, err)
		kept = nil
	}
	best, err := release.Newest(e.Keyring, kept)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	return best.Keys, nil
}

func (e *Env) readKeyring(dir string) (*release.Keyring, error) {
	raw, err := os.ReadFile(filepath.Join(dir, release.KeyringName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err1 := os.ReadFile(filepath.Join(dir, release.KeyringSLHSigName))
	d, err2 := os.ReadFile(filepath.Join(dir, release.KeyringEdSigName))
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	return release.VerifyKeptKeyring(e.Roots, raw, s, d)
}
