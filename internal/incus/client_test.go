package incus_test

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
	"github.com/sleek-inc/lxc-ui/internal/limits"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

var ctx = context.Background()

type world struct {
	d    *incusfake.Daemon
	st   tenancy.Store
	conn *incus.CertConnector
}

func newWorld(t *testing.T, projects ...string) *world {
	t.Helper()
	d, err := incusfake.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	dir := t.TempDir()
	w := &world{d: d, st: tenancy.Store{Dir: filepath.Join(dir, "tenants"), UID: -1, GID: -1}}
	for _, p := range projects {
		if _, err := tenancy.Ensure(ctx, d.Admin(), w.st, tenancy.Spec{Project: p, Containers: 3, Memory: "2GiB"}, false); err != nil {
			t.Fatal(err)
		}
	}
	pin := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(pin, d.ServerCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	w.conn = &incus.CertConnector{BaseURL: d.URL, ServerCert: pin, Dir: w.st.Dir}
	return w
}

func (w *world) tenant(t *testing.T, project string) incus.Tenant {
	t.Helper()
	tn, err := w.conn.Tenant(project)
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

func TestTenantLifecycle(t *testing.T) {
	w := newWorld(t, "alice")
	a := w.tenant(t, "alice")

	if err := a.Launch(ctx, "web-01", "debian/13", 1<<30, "alice@example.com", incus.NIC{}); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	list, err := a.Instances(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("Instances = %+v, %v", list, err)
	}
	in := list[0]
	if in.Name != "web-01" || !in.Running() || in.Image != "debian/13" || in.MemoryLimit != 1<<30 || in.MemoryUsage == 0 ||
		in.CPUNanos == 0 || len(in.IPv4) != 1 || len(in.IPv6) != 0 || in.UIDBase < 1000000 || in.CreatedBy != "alice@example.com" ||
		in.Config["security.idmap.isolated"] != "true" || in.CreatedAt.IsZero() {
		t.Fatalf("instance = %+v", in)
	}
	if u := incus.Usage(list); u.Instances != 1 || u.MemoryBytes != 1<<30 {
		t.Errorf("Usage = %+v", u)
	}
	lim, err := a.Limits(ctx)
	if err != nil || lim.Instances != 3 || lim.MemoryBytes != 2<<30 {
		t.Fatalf("Limits = %+v, %v", lim, err)
	}

	if err := a.Snapshot(ctx, "web-01", "before-upgrade"); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if err := a.Snapshot(ctx, "web-01", "before-upgrade"); !incus.IsConflict(err) {
		t.Errorf("duplicate snapshot: %v", err)
	}
	in, _ = a.Instance(ctx, "web-01")
	if len(in.Snapshots) != 1 || in.Snapshots[0].Name != "before-upgrade" || in.Snapshots[0].CreatedAt.IsZero() {
		t.Fatalf("snapshots = %+v", in.Snapshots)
	}

	if err := a.SetState(ctx, "web-01", incus.ActionStop); err != nil {
		t.Fatal(err)
	}
	in, _ = a.Instance(ctx, "web-01")
	if in.Running() || in.MemoryUsage != 0 || len(in.IPv4) != 0 {
		t.Fatalf("stopped instance = %+v", in)
	}
	// Stopping twice fails inside the operation; the error must surface.
	if err := a.SetState(ctx, "web-01", incus.ActionStop); err == nil || !strings.Contains(err.Error(), "already stopped") {
		t.Errorf("second stop: %v", err)
	}
	if err := a.SetState(ctx, "web-01", "freeze"); err == nil {
		t.Error("an action outside start/stop/restart was sent")
	}
	if err := a.SetState(ctx, "web-01", incus.ActionStart); err != nil {
		t.Fatal(err)
	}

	// Delete works on a running instance: it is stopped first.
	if err := a.Delete(ctx, "web-01"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := a.Instance(ctx, "web-01"); !incus.IsNotFound(err) {
		t.Fatalf("after delete: %v", err)
	}
	if err := a.Delete(ctx, "web-01"); !incus.IsNotFound(err) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestDaemonEnforcesLimits(t *testing.T) {
	w := newWorld(t, "alice")
	a := w.tenant(t, "alice")
	if err := a.Launch(ctx, "a", "debian/13", 1<<30, "x", incus.NIC{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Launch(ctx, "b", "debian/13", 2<<30, "x", incus.NIC{}); !incus.IsRefused(err) {
		t.Fatalf("launch over the memory limit: %v", err)
	}
	if err := a.Launch(ctx, "b", "debian/13", 512<<20, "x", incus.NIC{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Launch(ctx, "c", "debian/13", 256<<20, "x", incus.NIC{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Launch(ctx, "d", "debian/13", 128<<20, "x", incus.NIC{}); !incus.IsRefused(err) {
		t.Fatalf("fourth instance in a project limited to 3: %v", err)
	}
	if err := a.Launch(ctx, "a", "debian/13", 128<<20, "x", incus.NIC{}); !incus.IsRefused(err) {
		t.Fatalf("duplicate name: %v", err)
	}
}

func TestLaunchFailureInsideTheOperationSurfaces(t *testing.T) {
	w := newWorld(t, "alice")
	err := w.tenant(t, "alice").Launch(ctx, "web-01", "plan9/4", 1<<30, "x", incus.NIC{})
	var e *incus.Error
	if !errors.As(err, &e) || !strings.Contains(e.Message, "couldn't be found") {
		t.Fatalf("error = %v", err)
	}
	if got := w.d.InstanceNames("alice"); len(got) != 0 {
		t.Fatalf("a failed launch left %v", got)
	}
}

func TestSlowOperationReportsStillRunning(t *testing.T) {
	w := newWorld(t, "alice")
	w.d.SetFaults(incusfake.Faults{HangOperations: true})
	c, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	err := w.tenant(t, "alice").Launch(c, "web-01", "debian/13", 1<<30, "x", incus.NIC{})
	if !errors.Is(err, incus.ErrStillRunning) {
		t.Fatalf("error = %v, want ErrStillRunning", err)
	}
}

func TestNamesAreCheckedBeforeAnyRequest(t *testing.T) {
	w := newWorld(t, "alice")
	a := w.tenant(t, "alice")
	before := len(w.d.Calls())
	for _, bad := range []string{"", "../bob", "web-01?project=bob", "web-01/state", "Web", "a b", "web%2f01"} {
		if err := a.Launch(ctx, bad, "debian/13", 1<<30, "x", incus.NIC{}); err == nil {
			t.Errorf("Launch(%q) accepted", bad)
		}
		if _, err := a.Instance(ctx, bad); !incus.IsNotFound(err) {
			t.Errorf("Instance(%q): %v", bad, err)
		}
		if err := a.SetState(ctx, bad, incus.ActionStop); err == nil {
			t.Errorf("SetState(%q) accepted", bad)
		}
		if err := a.Delete(ctx, bad); err == nil {
			t.Errorf("Delete(%q) accepted", bad)
		}
		if err := a.Snapshot(ctx, bad, "s"); err == nil {
			t.Errorf("Snapshot(%q) accepted", bad)
		}
		if err := a.Snapshot(ctx, "web-01", bad); err == nil && bad != "" {
			t.Errorf("Snapshot(web-01, %q) accepted", bad)
		}
	}
	if err := a.Launch(ctx, "ok", "debian/13", 0, "x", incus.NIC{}); !errors.Is(err, limits.ErrBadRequest) {
		t.Errorf("zero memory: %v", err)
	}
	if after := len(w.d.Calls()); after != before {
		t.Errorf("%d requests reached the daemon for invalid names: %v", after-before, w.d.Calls()[before:])
	}
}

// Every request a tenant client sends names its own project and no other.
func TestEveryRequestCarriesTheTenantsProject(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	a := w.tenant(t, "alice")
	before := len(w.d.Calls())
	a.Launch(ctx, "web-01", "debian/13", 512<<20, "x", incus.NIC{})
	a.Instances(ctx)
	a.Instance(ctx, "web-01")
	a.Snapshot(ctx, "web-01", "s1")
	a.SetState(ctx, "web-01", incus.ActionRestart)
	a.Limits(ctx)
	a.Delete(ctx, "web-01")
	calls := w.d.Calls()[before:]
	if len(calls) < 10 {
		t.Fatalf("only %d calls recorded", len(calls))
	}
	for _, c := range calls {
		switch {
		case strings.Contains(c, "/1.0/operations/"):
		case strings.HasSuffix(c, " /1.0/projects/alice"):
		case strings.Contains(c, "project=alice") && !strings.Contains(c, "bob"):
		default:
			t.Errorf("request outside project alice: %s", c)
		}
	}
}

func TestConnectorOnlyServesTheProjectAskedFor(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	a := w.tenant(t, "alice")
	b := w.tenant(t, "bob")
	if a.Project() != "alice" || b.Project() != "bob" {
		t.Fatalf("projects %q, %q", a.Project(), b.Project())
	}
	a.Launch(ctx, "web-01", "debian/13", 512<<20, "x", incus.NIC{})
	if list, _ := b.Instances(ctx); len(list) != 0 {
		t.Fatalf("bob sees %v", list)
	}
	// There is no client for a project without a certificate, for a name that
	// is not a project, or for a path.
	for _, p := range []string{"carol", "", "default", "../alice", "alice/../bob", "alice/", "ALICE", "lxcui-canary-a"} {
		if tn, err := w.conn.Tenant(p); err == nil {
			t.Errorf("Tenant(%q) returned a client for %q", p, tn.Project())
		}
	}
	// A client is cached, and rebuilt when the certificate is reissued.
	if again := w.tenant(t, "alice"); again.Project() != "alice" {
		t.Fatal("cache returned the wrong project")
	}
	os.RemoveAll(filepath.Join(w.st.Dir, "alice"))
	if _, err := w.conn.Tenant("alice"); err == nil {
		t.Fatal("a client survived the removal of its certificate files")
	}
}

// Even with the right files, a tenant client pointed at another project is
// refused by the daemon. This is the wall that holds if the app picks wrong.
func TestWrongCertificateForProjectIsRefusedByTheDaemon(t *testing.T) {
	w := newWorld(t, "alice", "bob")
	// Stage the bug: bob's directory holds alice's certificate.
	for _, f := range []string{incus.CertFile, incus.KeyFile} {
		data, _ := os.ReadFile(filepath.Join(w.st.Dir, "alice", f))
		os.WriteFile(filepath.Join(w.st.Dir, "bob", f), data, 0o600)
	}
	b := w.tenant(t, "bob")
	if err := b.Launch(ctx, "evil", "debian/13", 512<<20, "x", incus.NIC{}); !incus.IsForbidden(err) {
		t.Fatalf("alice's certificate acted in bob: %v", err)
	}
	if _, err := b.Limits(ctx); !incus.IsForbidden(err) {
		t.Fatalf("alice's certificate read bob's project: %v", err)
	}
}

func TestServerCertificateIsPinned(t *testing.T) {
	w := newWorld(t, "alice")
	otherPEM, _, _ := incusfake.SelfSigned("impostor", true)
	pair, err := tls.LoadX509KeyPair(filepath.Join(w.st.Dir, "alice", incus.CertFile), filepath.Join(w.st.Dir, "alice", incus.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	api, err := incus.NewTLS(w.d.URL, otherPEM, pair)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Instances(ctx, "alice"); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("connected to a daemon with an unpinned certificate: %v", err)
	}
	for _, bad := range []string{"http://127.0.0.1:8443", "https://", "127.0.0.1:8443", "https://127.0.0.1:8443/1.0"} {
		if _, err := incus.NewTLS(bad, w.d.ServerCertPEM, pair); err == nil {
			t.Errorf("NewTLS(%q) accepted", bad)
		}
	}
	if _, err := incus.NewTLS(w.d.URL, []byte("not pem"), pair); err == nil {
		t.Error("NewTLS accepted a pin that is not a certificate")
	}
}

func TestAdminSocket(t *testing.T) {
	w := newWorld(t, "alice")
	admin := w.d.Admin()
	s, err := admin.Server(ctx)
	if err != nil || s.Config["core.https_address"] != "127.0.0.1:8443" {
		t.Fatalf("Server = %+v, %v", s, err)
	}
	all, err := admin.AllInstances(ctx)
	if err != nil || len(all) != 0 {
		t.Fatalf("AllInstances = %v, %v", all, err)
	}
	if _, err := admin.Project(ctx, "nope"); !incus.IsNotFound(err) {
		t.Fatalf("missing project: %v", err)
	}
}
