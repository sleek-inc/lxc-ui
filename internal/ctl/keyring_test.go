package ctl

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/release"
	"github.com/sleek-inc/lxc-ui/internal/release/releasetest"
)

// The tests' root and keyrings (releasetest: a stand-in SLH-DSA signature
// of the right size, real Ed25519).
//
//	ring1  serial 1: releaseSigner and oldSigner
//	ring2  serial 2: releaseSigner only, which revokes oldSigner
//	ring3  serial 3: oldSigner only, so a test can tell it took ring3
var (
	keyringOnce         sync.Once
	testRoot            *releasetest.Root
	oldSigner           *release.Signer
	ring1, ring2, ring3 *release.Keyring
	ring2Stranger       *release.Keyring // serial 2, signed by another root
	ring2Other          *release.Keyring // serial 2, different contents
)

func keyrings(t *testing.T) {
	t.Helper()
	keyringOnce.Do(func() {
		var err error
		if oldSigner, err = release.GenerateSigner(); err != nil {
			panic(err)
		}
		testRoot = releasetest.NewRoot()
		ring1 = testRoot.Keyring(1, releaseSigner.Key(), oldSigner.Key())
		ring2 = testRoot.Keyring(2, releaseSigner.Key())
		ring3 = testRoot.Keyring(3, oldSigner.Key())
		ring2Stranger = releasetest.NewRoot().Keyring(2, oldSigner.Key())
		ring2Other = testRoot.Keyring(2, oldSigner.Key())
	})
}

// keep writes ring into the machine's kept keyring, as the system's
// keyring tool would after checking both signatures.
func keep(m *machine, ring *release.Keyring) {
	m.t.Helper()
	dir := m.path(pathKeyring)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		m.t.Fatal(err)
	}
	for name, b := range map[string][]byte{release.KeyringName: ring.Raw, release.KeyringSLHSigName: ring.SLHSig, release.KeyringEdSigName: ring.EdSig} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			m.t.Fatal(err)
		}
	}
}

// rootedMachine is a machine with the test root built in and builtIn as
// its built-in keyring. Call keyrings first.
func rootedMachine(t *testing.T, builtIn *release.Keyring) *machine {
	m := newMachine(t)
	m.e.Roots = []release.RootKey{testRoot.Key()}
	m.e.Keyring = builtIn
	m.e.ReleaseKeys = nil
	return m
}

func keyFPs(keys []release.Key) string {
	var s []string
	for _, k := range keys {
		s = append(s, k.Fingerprint())
	}
	return strings.Join(s, ",")
}

func TestReleaseKeysWithoutRootUseTheBuiltInPair(t *testing.T) {
	m := newMachine(t)
	m.e.ReleaseKeys = []release.Key{releaseSigner.Key()}
	keys, err := m.e.releaseKeys()
	if err != nil || keyFPs(keys) != releaseSigner.Key().Fingerprint() {
		t.Fatalf("%v, %v", keys, err)
	}
	m.e.ReleaseKeys = nil
	if _, err := m.e.releaseKeys(); err == nil {
		t.Fatal("no key at all was accepted")
	}
}

func TestReleaseKeysFollowTheNewestKeyring(t *testing.T) {
	keyrings(t)
	m := rootedMachine(t, ring1)
	var stderr bytes.Buffer
	m.e.Stderr = &stderr

	// Nothing kept: the built-in keyring, silently, and nothing is written.
	keys, err := m.e.releaseKeys()
	if err != nil || keyFPs(keys) != keyFPs(ring1.Keys) || stderr.Len() != 0 {
		t.Fatalf("built-in: %v, %v, %q", keyFPs(keys), err, stderr.String())
	}
	if _, err := os.Stat(m.path(pathKeyring)); !os.IsNotExist(err) {
		t.Errorf("lxc-uictl wrote the kept keyring: %v", err)
	}

	// Serial 2 kept, which drops oldSigner.
	keep(m, ring2)
	if keys, err = m.e.releaseKeys(); err != nil || keyFPs(keys) != keyFPs(ring2.Keys) {
		t.Fatalf("serial 2: %v, %v", keyFPs(keys), err)
	}

	// A binary that knows serial 3 wins over the kept serial 2; one that
	// knows serial 1 never takes the kept serial 2 back.
	m.e.Keyring = ring3
	if keys, err = m.e.releaseKeys(); err != nil || keyFPs(keys) != keyFPs(ring3.Keys) {
		t.Fatalf("built-in 3: %v, %v", keyFPs(keys), err)
	}
	m.e.Keyring = ring1

	// A keyring from another root, or the kept files edited, count for
	// nothing, with a warning.
	keep(m, ring2Stranger)
	if keys, err = m.e.releaseKeys(); err != nil || keyFPs(keys) != keyFPs(ring1.Keys) {
		t.Fatalf("stranger: %v, %v", keyFPs(keys), err)
	}
	if !strings.Contains(stderr.String(), "not signed by the root") {
		t.Errorf("stranger warning: %q", stderr.String())
	}
	keep(m, ring2)
	os.WriteFile(m.path(pathKeyring+"/KEYRING"), ring3.Raw, 0o644)
	stderr.Reset()
	if keys, err = m.e.releaseKeys(); err != nil || keyFPs(keys) != keyFPs(ring1.Keys) {
		t.Fatalf("edited kept keyring: %v, %v", keyFPs(keys), err)
	}
	if !strings.Contains(stderr.String(), "is unusable and is ignored") {
		t.Errorf("edited warning: %q", stderr.String())
	}
	os.Remove(m.path(pathKeyring + "/" + release.KeyringSLHSigName))
	keep(m, ring2)
	os.Remove(m.path(pathKeyring + "/" + release.KeyringSLHSigName))
	stderr.Reset()
	if keys, err = m.e.releaseKeys(); err != nil || keyFPs(keys) != keyFPs(ring1.Keys) || stderr.Len() == 0 {
		t.Fatalf("missing SLH-DSA signature: %v, %v, %q", keyFPs(keys), err, stderr.String())
	}
}

func TestReleaseKeysRefuseTwoKeyringsWithOneSerial(t *testing.T) {
	keyrings(t)
	m := rootedMachine(t, ring2)
	keep(m, ring2Other)
	if _, err := m.e.releaseKeys(); err == nil || !strings.Contains(err.Error(), "two different keyrings carry serial 2") {
		t.Fatalf("err = %v", err)
	}
}

// End to end: with a root built in, a release signed by a key the newest
// keyring revoked is refused, and one signed by a listed key goes in.
func TestUpgradeTrustsOnlyTheNewestKeyring(t *testing.T) {
	keyrings(t)
	t.Run("revoked key", func(t *testing.T) {
		m := rootedMachine(t, ring1)
		rel := m.nextRelease()
		rel.signer = oldSigner
		m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": rel})
		m.e.ReleaseKeys = nil
		keep(m, ring2)
		code, out := m.run("upgrade")
		if code != 1 || !strings.Contains(out, "not signed by a trusted release key") || m.read(pathRelease) != "v0.1.0\n" {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
	t.Run("listed key", func(t *testing.T) {
		m := rootedMachine(t, ring1)
		m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
		m.e.ReleaseKeys = nil
		keep(m, ring2)
		code, out := m.run("upgrade")
		if code != 0 || m.read(pathRelease) != "v0.1.1\n" {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
}
