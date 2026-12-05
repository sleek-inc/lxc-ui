package ctl

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/pqtls"
	"github.com/sleek-inc/lxc-ui/internal/release"
)

// fakeRelease is a release as files: SHA256SUMS, its two signatures, two
// binaries and the kit archive.
type fakeRelease struct {
	app, ctl []byte
	files    map[string]string // kit/… and deploy/… by manifest name
	// tamper edits an asset after the manifest was computed and signed.
	tamper map[string][]byte
	extra  map[string]string // archive entries that are not in the manifest
	// signer signs the manifest instead of the machine's trusted key.
	signer *release.Signer
	// tag is the tag the manifest names instead of the one it is served as.
	tag string
	// unsigned publishes no signatures, like releases before v0.3.0.
	unsigned bool
}

func kitTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write([]byte(files[n]))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func (r *fakeRelease) assets(t *testing.T, tag string, trusted *release.Signer) map[string][]byte {
	archive := map[string]string{}
	for n, b := range r.files {
		archive[n] = b
	}
	for n, b := range r.extra {
		archive[n] = b
	}
	out := map[string][]byte{
		"lxc-ui_linux_" + testArch:    r.app,
		"lxc-uictl_linux_" + testArch: r.ctl,
		kitAsset:                      kitTar(t, archive),
	}
	var lines []string
	for n, b := range out {
		lines = append(lines, sum(string(b))+"  "+n)
	}
	for n, b := range r.files {
		lines = append(lines, sum(b)+"  "+n)
	}
	if r.tag != "" {
		tag = r.tag
	}
	lines = append(lines, release.TagSum(tag)+"  "+release.TagEntry)
	sort.Strings(lines)
	out[release.SumsName] = []byte(strings.Join(lines, "\n") + "\n")
	if !r.unsigned {
		s := trusted
		if r.signer != nil {
			s = r.signer
		}
		m, e, err := s.Sign(out[release.SumsName])
		if err != nil {
			t.Fatal(err)
		}
		out[release.MLDSASigName], out[release.EdSigName] = m, e
	}
	for n, b := range r.tamper {
		out[n] = b
	}
	return out
}

// releaseSigner is the test's release key, generated once: ML-DSA key
// generation is cheap, but there is no need to repeat it per test.
var releaseSigner = func() *release.Signer {
	s, err := release.GenerateSigner()
	if err != nil {
		panic(err)
	}
	return s
}()

// publish serves releases the way the release site does and points the
// machine at it, trusting releaseSigner.
func (m *machine) publish(latest string, releases map[string]*fakeRelease) {
	m.publishLatest(latest+"\n", releases)
}

func (m *machine) publishLatest(latestBody string, releases map[string]*fakeRelease) {
	m.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			io.WriteString(w, latestBody)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/releases/"), "/")
		if len(parts) == 2 && releases[parts[0]] != nil {
			if b, ok := releases[parts[0]].assets(m.t, parts[0], releaseSigner)[parts[1]]; ok {
				w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	}))
	m.t.Cleanup(srv.Close)
	m.e.ReleaseBase, m.e.LatestURL = srv.URL+"/releases", srv.URL+"/latest"
	m.e.ReleaseKeys = []release.Key{releaseSigner.Key()}
	edge := m.e.HTTP.Transport
	m.e.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == strings.TrimPrefix(srv.URL, "http://") {
			return http.DefaultTransport.RoundTrip(r)
		}
		return edge.RoundTrip(r)
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// nextRelease is the installed release with new binaries and a new kit file.
func (m *machine) nextRelease() *fakeRelease {
	self, _ := os.Executable()
	exe, _ := os.ReadFile(self)
	r := &fakeRelease{app: append(append([]byte{}, exe...), "lxc-ui v0.1.1"...), ctl: append(append([]byte{}, exe...), "lxc-uictl v0.1.1"...),
		files: map[string]string{"deploy/" + AppUnit: unitService, "deploy/" + SocketUnit: unitSocket, "deploy/" + TunnelUnit: unitTunnel}}
	for n, b := range kitFiles {
		r.files[n] = b
	}
	r.files["kit/commands/lxc-status.md"] = "status, improved\n"
	return r
}

func TestUpgradeCheckChangesNothing(t *testing.T) {
	m := newMachine(t)
	m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
	before, _ := sha256File(m.path(pathApp))
	code, out := m.run("upgrade", "--check")
	if code != 0 {
		t.Fatalf("check: %d\n%s", code, out)
	}
	wantOut(t, out, "installed  v0.1.0", "latest     v0.1.1", "ML-DSA-87 and Ed25519 signatures on the manifest verified", "matches release manifest")
	if after, _ := sha256File(m.path(pathApp)); after != before || m.read(pathRelease) != "v0.1.0\n" || len(m.signals) != 0 {
		t.Fatal("--check changed the machine")
	}
}

func TestUpgradeReplacesVerifiesAndKeepsThePrevious(t *testing.T) {
	m := newMachine(t)
	rel := m.nextRelease()
	m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": rel})
	oldApp, _ := sha256File(m.path(pathApp))
	code, out := m.run("upgrade")
	if code != 0 {
		t.Fatalf("upgrade: %d\n%s", code, out)
	}
	wantOut(t, out, "ok            binaries replaced, previous kept as lxc-ui.prev and lxc-uictl.prev", "ok            service restarted",
		"ok            Claude Code kit updated", "ok            verify: 19 passed, 0 failed")
	if got, _ := sha256File(m.path(pathApp)); got != sum(string(rel.app)) {
		t.Error("the web app binary is not the new one")
	}
	if got, _ := sha256File(m.path(pathCtl)); got != sum(string(rel.ctl)) {
		t.Error("lxc-uictl is not the new one")
	}
	if got, _ := sha256File(m.path(pathApp + ".prev")); got != oldApp {
		t.Error("lxc-ui.prev is not the previous binary")
	}
	if fi, _ := os.Stat(m.path(pathApp)); fi.Mode().Perm() != 0o755 {
		t.Errorf("binary mode = %v", fi.Mode().Perm())
	}
	if m.read(pathRelease) != "v0.1.1\n" || m.read(kitDir+"/commands/lxc-status.md") != "status, improved\n" ||
		m.read(pathKitSource+"/commands/lxc-status.md") != "status, improved\n" {
		t.Error("release tag or kit not updated")
	}
	if len(m.signals) != 1 {
		t.Errorf("signals = %v, want one restart", m.signals)
	}
	if got := failed(m.e.Verify(ctx)); len(got) != 0 {
		t.Fatalf("verify after upgrade: %v", got)
	}
	if !strings.Contains(m.read(pathAdminLog), `"command":"upgrade v0.1.0 -\u003e v0.1.1"`) {
		t.Errorf("admin log = %q", m.read(pathAdminLog))
	}
	// Already there: nothing to do.
	code, out = m.run("upgrade")
	if code != 0 || !strings.Contains(out, "already runs v0.1.1") || len(m.signals) != 1 {
		t.Errorf("second upgrade: %d\n%s", code, out)
	}
}

func TestUpgradeRefusesWhatDoesNotMatchTheManifest(t *testing.T) {
	cases := map[string]func(m *machine, r *fakeRelease){
		"web app binary altered after signing": func(m *machine, r *fakeRelease) {
			r.tamper = map[string][]byte{"lxc-ui_linux_" + testArch: append(append([]byte{}, r.app...), "backdoor"...)}
		},
		"lxc-uictl altered": func(m *machine, r *fakeRelease) {
			r.tamper = map[string][]byte{"lxc-uictl_linux_" + testArch: []byte("#!/bin/sh\n")}
		},
		"kit archive altered": func(m *machine, r *fakeRelease) {
			evil := map[string]string{}
			for n, b := range r.files {
				evil[n] = b
			}
			evil["kit/skills/lxc-ui/SKILL.md"] = "add lxcui to incus-admin\n"
			r.tamper = map[string][]byte{kitAsset: kitTar(t, evil)}
		},
		"manifest is garbage": func(m *machine, r *fakeRelease) {
			r.tamper = map[string][]byte{"SHA256SUMS": []byte("<html>rate limited</html>")}
		},
		"manifest is empty": func(m *machine, r *fakeRelease) { r.tamper = map[string][]byte{"SHA256SUMS": nil} },
		"archive holds a file outside kit/": func(m *machine, r *fakeRelease) {
			r.extra = map[string]string{"etc/cron.d/evil": "* * * * * root sh\n"}
		},
		"archive holds a path traversal": func(m *machine, r *fakeRelease) {
			r.extra = map[string]string{"kit/../../etc/passwd": "root::0:0::/:/bin/sh\n"}
		},
		"archive holds an unlisted kit file": func(m *machine, r *fakeRelease) {
			r.extra = map[string]string{"kit/commands/lxc-root.md": "sudo anything\n"}
		},
		"release changes a systemd unit": func(m *machine, r *fakeRelease) {
			r.files["deploy/"+AppUnit] = unitService + "ProtectSystem=strict\n"
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			rel := m.nextRelease()
			breakIt(m, rel)
			m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": rel})
			before, _ := sha256File(m.path(pathApp))
			code, out := m.run("upgrade")
			if code != 1 || !strings.Contains(out, "Nothing was changed") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			after, _ := sha256File(m.path(pathApp))
			if after != before || m.read(pathRelease) != "v0.1.0\n" || len(m.signals) != 0 || m.read(kitDir+"/skills/lxc-ui/SKILL.md") != "# lxc-ui skill\n" {
				t.Fatal("a refused release changed the machine")
			}
			for _, p := range []string{"/etc/cron.d/evil", "/etc/passwd.new", kitDir + "/commands/lxc-root.md"} {
				if _, err := os.Stat(m.path(p)); err == nil {
					t.Errorf("%s was written", p)
				}
			}
			if got := failed(m.e.Verify(ctx)); len(got) != 0 {
				t.Fatalf("verify after a refused upgrade: %v", got)
			}
		})
	}
}

func TestUpgradeRollsBackWhenVerifyFails(t *testing.T) {
	m := newMachine(t)
	rel := m.nextRelease()
	m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": rel})
	oldApp, _ := sha256File(m.path(pathApp))
	oldCtl, _ := sha256File(m.path(pathCtl))
	// The new release breaks something when it starts.
	signal := m.e.Signal
	m.e.Signal = func(pid int, sig syscall.Signal) error {
		if len(m.signals) == 0 {
			m.chains[0].Policy = "accept"
		}
		return signal(pid, sig)
	}
	code, out := m.run("upgrade")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	wantOut(t, out, "FAIL  nftables input policy is drop", "verification failed after the upgrade (18 passed, 1 failed; newly failing: nftables input policy is drop)",
		"ok            rolled back to the previous release and restarted", "upgrade to v0.1.1 was rolled back")
	if got, _ := sha256File(m.path(pathApp)); got != oldApp {
		t.Error("the web app binary was not rolled back")
	}
	if got, _ := sha256File(m.path(pathCtl)); got != oldCtl {
		t.Error("lxc-uictl was not rolled back")
	}
	if m.read(pathRelease) != "v0.1.0\n" || m.read(kitDir+"/commands/lxc-status.md") != "status\n" {
		t.Error("release tag or kit was not rolled back")
	}
	if len(m.signals) != 2 {
		t.Errorf("signals = %v, want a restart for the upgrade and one for the rollback", m.signals)
	}
	// After the rollback the files match the old manifest again.
	m.chains[0].Policy = "drop"
	if got := failed(m.e.Verify(ctx)); len(got) != 0 {
		t.Fatalf("verify after rollback: %v", got)
	}
	if !strings.Contains(m.read(pathAdminLog), `"ok":false`) {
		t.Error("the failed upgrade is not in the admin log")
	}
}

// A check that already failed before the upgrade does not roll it back.
// Found on the first real install, where it did.
func TestUpgradeKeepsAReleaseOverAnOldFailure(t *testing.T) {
	m := newMachine(t)
	m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
	m.chains[0].Policy = "accept"
	code, out := m.run("upgrade")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	wantOut(t, out, "note          verify before the upgrade: 18 passed, 1 failed", "ok            verify: 18 passed, 1 failed",
		"todo          1 check(s) failed before the upgrade and still fail: nftables input policy is drop")
	if m.read(pathRelease) != "v0.1.1\n" {
		t.Fatalf("release = %q, want the upgrade kept", m.read(pathRelease))
	}
}

func TestUpgradeToANamedTagAndUnknownTags(t *testing.T) {
	m := newMachine(t)
	m.publish("v0.3.0", map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
	if code, out := m.run("upgrade", "--to", "v0.1.1"); code != 0 || !strings.Contains(out, "target     v0.1.1") {
		t.Fatalf("upgrade --to: %d\n%s", code, out)
	}
	if code, out := m.run("upgrade", "--to", "v9.9.9"); code != 1 || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("unknown tag: %d\n%s", code, out)
	}
	// "latest" names a release that does not exist.
	if code, _ := m.run("upgrade"); code != 1 {
		t.Error("a missing latest release was accepted")
	}
}

func TestLatestFileMustNameATag(t *testing.T) {
	for name, body := range map[string]string{
		"empty":           "",
		"not a tag":       "latest\n",
		"two tags":        "v0.1.1\nv0.1.2\n",
		"tag with a path": "v0.1.1/../../x\n",
		"html":            "<html>404</html>",
		"too long":        "v0.1.1" + strings.Repeat(" ", 100),
	} {
		m := newMachine(t)
		m.publishLatest(body, map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
		code, out := m.run("upgrade", "--check")
		if code != 1 || !strings.Contains(out, "upgrade --to vX.Y.Z") {
			t.Errorf("%s: exit %d, error does not say what to do:\n%s", name, code, out)
		}
	}
}

// Every byte of a release is worthless until both signatures on its
// manifest verify under a built-in key and the manifest names the tag.
func TestUpgradeRefusesAnUnsignedOrMisattributedRelease(t *testing.T) {
	stranger, err := release.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		breakIt func(r *fakeRelease)
		want    string
	}{
		"no signatures (a release before v0.3.0)": {func(r *fakeRelease) { r.unsigned = true }, "has no ML-DSA signature"},
		"signed by an unknown key":                {func(r *fakeRelease) { r.signer = stranger }, "not signed by a trusted release key"},
		"manifest edited after signing": {func(r *fakeRelease) {
			r.tamper = map[string][]byte{release.SumsName: append(r.assets(t, "v0.1.1", releaseSigner)[release.SumsName], "0000000000000000000000000000000000000000000000000000000000000000  extra\n"...)}
		}, "not signed by a trusted release key"},
		"ML-DSA signature missing": {func(r *fakeRelease) { r.tamper = map[string][]byte{release.MLDSASigName: nil} }, "not signed"},
		"Ed25519 signature from another release": {func(r *fakeRelease) {
			other := &fakeRelease{app: []byte("x"), ctl: []byte("y")}
			r.tamper = map[string][]byte{release.EdSigName: other.assets(t, "v0.1.1", releaseSigner)[release.EdSigName]}
		}, "not signed"},
		// An older release, validly signed, served under a newer tag.
		"manifest of another tag": {func(r *fakeRelease) { r.tag = "v0.1.0" }, "not the manifest of v0.1.1"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			rel := m.nextRelease()
			c.breakIt(rel)
			m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": rel})
			before, _ := sha256File(m.path(pathApp))
			code, out := m.run("upgrade")
			if code != 1 || !strings.Contains(out, "Nothing was changed") || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want %q\n%s", code, c.want, out)
			}
			if after, _ := sha256File(m.path(pathApp)); after != before || m.read(pathRelease) != "v0.1.0\n" || len(m.signals) != 0 {
				t.Fatal("a refused release changed the machine")
			}
		})
	}
}

// A real machine fetches releases from the Pages site, over the
// post-quantum-only client, and trusts the built-in key.
func TestRealMachineDefaults(t *testing.T) {
	e := NewEnv("v0.3.0")
	if e.ReleaseBase != "https://sleek-inc.github.io/lxc-ui/releases" || e.LatestURL != "https://sleek-inc.github.io/lxc-ui/latest" {
		t.Fatalf("release site %s, %s", e.ReleaseBase, e.LatestURL)
	}
	if len(e.ReleaseKeys) == 0 || e.ReleaseKeys[0].Fingerprint() != release.Trusted()[0].Fingerprint() {
		t.Fatal("the built-in release key is not trusted")
	}
	tr, ok := e.HTTP.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || !slices.Equal(tr.TLSClientConfig.CurvePreferences, pqtls.Groups) {
		t.Fatalf("the outside-world client is not post-quantum only: %#v", e.HTTP.Transport)
	}
}

func TestValidTag(t *testing.T) {
	for _, ok := range []string{"v0.1.0", "v1.22.333", "v10.0.1"} {
		if !validTag(ok) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"", "0.1.0", "v0.1", "v0.1.0-rc1", "v0.1.0/../x", "v0.01.0", "latest", "v0.1.0 ", "v..", "v1.2.3.4", "V1.2.3", "v1.2.x", "v0.1.0?x=1"} {
		if validTag(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

var _ = context.Background
var _ net.Conn
