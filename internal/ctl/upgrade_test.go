package ctl

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// fakeRelease is a GitHub release as files: SHA256SUMS, two binaries and the
// kit archive.
type fakeRelease struct {
	app, ctl []byte
	files    map[string]string // kit/… and deploy/… by manifest name
	// tamper edits an asset after the manifest was computed.
	tamper map[string][]byte
	extra  map[string]string // archive entries that are not in the manifest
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

func (r *fakeRelease) assets(t *testing.T) map[string][]byte {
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
	sort.Strings(lines)
	out["SHA256SUMS"] = []byte(strings.Join(lines, "\n") + "\n")
	for n, b := range r.tamper {
		out[n] = b
	}
	return out
}

// publish serves releases the way GitHub does and points the machine at it.
func (m *machine) publish(latest string, releases map[string]*fakeRelease) {
	m.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/") && m.apiLimited:
			w.Header().Set("X-RateLimit-Remaining", "0")
			http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
			return
		case r.URL.Path == "/api/releases/latest":
			fmt.Fprintf(w, `{"tag_name":%q}`, latest)
			return
		case r.URL.Path == "/latest": // github.com/<repo>/releases/latest
			http.Redirect(w, r, "http://"+r.Host+"/tag/"+latest, http.StatusFound)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/download/"), "/")
		if len(parts) == 2 && releases[parts[0]] != nil {
			if b, ok := releases[parts[0]].assets(m.t)[parts[1]]; ok {
				w.Write(b)
				return
			}
		}
		http.NotFound(w, r)
	}))
	m.t.Cleanup(srv.Close)
	m.e.ReleaseBase, m.e.APIBase = srv.URL+"/download", srv.URL+"/api"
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
		files: map[string]string{"deploy/" + AppUnit: unitService, "deploy/" + SocketUnit: unitSocket}}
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
	wantOut(t, out, "installed  v0.1.0", "latest     v0.1.1", "matches release manifest")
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

func TestLatestReleaseWithoutGitHubsAPI(t *testing.T) {
	m := newMachine(t)
	m.publish("v0.1.1", map[string]*fakeRelease{"v0.1.1": m.nextRelease()})
	m.apiLimited = true
	if code, out := m.run("upgrade", "--check"); code != 0 || !strings.Contains(out, "latest     v0.1.1") {
		t.Fatalf("check with the API rate-limited: %d\n%s", code, out)
	}
	if code, out := m.run("upgrade"); code != 0 || !strings.Contains(out, "latest     v0.1.1") {
		t.Fatalf("upgrade with the API rate-limited: %d\n%s", code, out)
	}
	if got := m.e.installedTag(); got != "v0.1.1" {
		t.Errorf("installed %s after the upgrade", got)
	}
}

func TestLatestReleaseRedirectMustNameATag(t *testing.T) {
	for name, loc := range map[string]string{
		"no release yet":  "/releases",
		"not a tag":       "/tag/latest",
		"not a tag page":  "/download/v0.1.1",
		"tag with a path": "/tag/v0.1.1/../../x",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/latest" {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
				return
			}
			http.Error(w, "rate limited", http.StatusForbidden)
		}))
		e := &Env{HTTP: srv.Client(), ReleaseBase: srv.URL + "/download", APIBase: srv.URL + "/api"}
		if tag, err := e.latestTag(context.Background()); err == nil {
			t.Errorf("%s: accepted %q", name, tag)
		} else if !strings.Contains(err.Error(), "upgrade --to vX.Y.Z") {
			t.Errorf("%s: error does not say what to do: %v", name, err)
		}
		srv.Close()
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
