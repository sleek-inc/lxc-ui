package tenancy

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
	"github.com/sleek-inc/lxc-ui/internal/lan"
)

var ctx = context.Background()

type world struct {
	d     *incusfake.Daemon
	admin *incus.API
	st    Store
}

func newWorld(t *testing.T) *world {
	t.Helper()
	d, err := incusfake.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return &world{d: d, admin: d.Admin(), st: Store{Dir: filepath.Join(t.TempDir(), "tenants"), UID: -1, GID: -1}}
}

func (w *world) ensure(t *testing.T, project string) []Step {
	t.Helper()
	steps, err := Ensure(ctx, w.admin, w.st, Spec{Project: project, Containers: 3, Memory: "2GiB"}, false)
	if err != nil {
		t.Fatalf("Ensure(%s): %v", project, err)
	}
	return steps
}

func (w *world) as(t *testing.T, project string) *incus.API {
	t.Helper()
	api, err := Client(w.st, project, w.d.URL, w.d.ServerCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func changed(steps []Step) int {
	n := 0
	for _, s := range steps {
		if s.Changed {
			n++
		}
	}
	return n
}

func empty(name string, extra map[string]string) incus.InstancePost {
	cfg := map[string]string{"limits.memory": "256MiB"}
	for k, v := range extra {
		cfg[k] = v
	}
	return incus.InstancePost{Name: name, Type: "container", Source: incus.InstanceSource{Type: "none"}, Config: cfg}
}

func TestEnsureBuildsATenantAndIsIdempotent(t *testing.T) {
	w := newWorld(t)
	if n := changed(w.ensure(t, "alice")); n < 5 {
		t.Fatalf("first run changed %d steps, want the ACL, bridge, project, limits, profile and certificate", n)
	}
	p, err := w.admin.Project(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if bad := CheckPolicy(p, nil); len(bad) != 0 {
		t.Fatalf("fresh project violates its own policy: %v", bad)
	}
	if p.Config["limits.containers"] != "3" || p.Config["limits.memory"] != "2GiB" {
		t.Errorf("limits = %v", p.Config)
	}
	prof, _ := w.admin.Profile(ctx, "alice", "default")
	if prof.Config["security.idmap.isolated"] != "true" || prof.Devices["root"]["pool"] != "default" ||
		prof.Devices["eth0"]["network"] != p.Config["restricted.networks.access"] {
		t.Errorf("profile = %+v", prof)
	}
	// The certificate is private to its owner and scoped to this one project.
	for _, f := range []string{incus.CertFile, incus.KeyFile} {
		fi, err := os.Stat(filepath.Join(w.st.Dir, "alice", f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, mode %v", f, err, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(filepath.Join(w.st.Dir, "alice")); fi.Mode().Perm() != 0o700 {
		t.Errorf("tenant dir mode %v", fi.Mode().Perm())
	}
	certs, _ := w.admin.Certificates(ctx)
	if len(certs) != 1 || !certs[0].Restricted || !reflect.DeepEqual(certs[0].Projects, []string{"alice"}) || certs[0].Name != "lxc-ui-alice" {
		t.Fatalf("trust store = %+v", certs)
	}

	before := w.d.ProjectNames()
	if steps := w.ensure(t, "alice"); changed(steps) != 0 {
		t.Fatalf("second run changed something: %+v", steps)
	}
	if after, _ := w.admin.Certificates(ctx); len(after) != 1 || after[0].Fingerprint != certs[0].Fingerprint {
		t.Fatal("second run reissued the certificate")
	}
	if !reflect.DeepEqual(before, w.d.ProjectNames()) {
		t.Fatal("second run changed the project list")
	}
}

func TestEnsureDryRunChangesNothing(t *testing.T) {
	w := newWorld(t)
	steps, err := Ensure(ctx, w.admin, w.st, Spec{Project: "alice"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if changed(steps) < 5 {
		t.Fatalf("dry run reported too little: %+v", steps)
	}
	if got := w.d.ProjectNames(); !reflect.DeepEqual(got, []string{"default"}) {
		t.Fatalf("dry run created projects: %v", got)
	}
	if nets, _ := w.admin.Networks(ctx); len(nets) != 1 {
		t.Fatalf("dry run created networks: %+v", nets)
	}
	if certs, _ := w.admin.Certificates(ctx); len(certs) != 0 {
		t.Fatal("dry run added a certificate")
	}
	if _, err := os.Stat(w.st.Dir); !os.IsNotExist(err) {
		t.Fatal("dry run wrote files")
	}
}

func TestEnsureRejectsBadSpecs(t *testing.T) {
	w := newWorld(t)
	for _, s := range []Spec{
		{Project: "default"}, {Project: "../x"}, {Project: "Alice"}, {Project: "lxcui-canary-a"},
		{Project: "ok", Memory: "lots"}, {Project: "ok", Containers: -1},
	} {
		if _, err := Ensure(ctx, w.admin, w.st, s, false); err == nil {
			t.Errorf("Ensure(%+v) accepted", s)
		}
	}
	if got := w.d.ProjectNames(); len(got) != 1 {
		t.Fatalf("a rejected spec left projects behind: %v", got)
	}
}

func TestEnsureRepairsPolicyDrift(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.d.SetProjectConfig("alice", "restricted", "false")
	w.d.SetProjectConfig("alice", "restricted.containers.privilege", "allow")
	w.d.SetProjectConfig("alice", "restricted.devices.disk.paths", "/")
	p, _ := w.admin.Project(ctx, "alice")
	if bad := CheckPolicy(p, nil); len(bad) != 3 {
		t.Fatalf("CheckPolicy found %d problems, want 3: %v", len(bad), bad)
	}
	steps := w.ensure(t, "alice")
	if changed(steps) != 1 || !strings.Contains(steps[1].What, "policy restored") {
		t.Fatalf("steps = %+v", steps)
	}
	p, _ = w.admin.Project(ctx, "alice")
	if bad := CheckPolicy(p, nil); len(bad) != 0 {
		t.Fatalf("still drifting: %v", bad)
	}
	if p.Config["limits.containers"] != "3" {
		t.Error("repair touched the limits")
	}
}

// Incus 6.0.5 answers a project PATCH by replacing the whole config with the
// keys sent. A repair of one key must therefore never PATCH, and must leave
// every other key, the limits and the features in place.
func TestEnsureRepairKeepsTheRestOfTheConfig(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	before, _ := w.admin.Project(ctx, "alice")
	w.d.SetProjectConfig("alice", "restricted.devices.proxy", "allow")
	w.ensure(t, "alice")
	for _, c := range w.d.Calls() {
		if strings.HasPrefix(c, "PATCH /1.0/projects/") {
			t.Fatalf("Ensure sent %s; Incus 6.0.5 replaces the whole config on a project PATCH", c)
		}
	}
	after, _ := w.admin.Project(ctx, "alice")
	if !reflect.DeepEqual(before.Config, after.Config) {
		t.Fatalf("repair changed more than the drifted key:\nbefore %v\nafter  %v", before.Config, after.Config)
	}
}

// A project whose config was wiped by such a PATCH gets its policy, its
// features and limits back.
func TestEnsureRestoresAWipedConfig(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	p, _ := w.admin.Project(ctx, "alice")
	for k := range p.Config {
		if k != "restricted.networks.access" {
			w.d.SetProjectConfig("alice", k, "")
		}
	}
	p, _ = w.admin.Project(ctx, "alice")
	bad := CheckPolicy(p, nil)
	for _, want := range []string{"restricted=", "features.profiles=", "limits.containers is unset", "limits.memory is unset"} {
		found := false
		for _, b := range bad {
			found = found || strings.HasPrefix(b, want)
		}
		if !found {
			t.Errorf("CheckPolicy of a wiped project does not report %q: %v", want, bad)
		}
	}
	w.ensure(t, "alice")
	p, _ = w.admin.Project(ctx, "alice")
	if bad := CheckPolicy(p, nil); len(bad) != 0 {
		t.Fatalf("still short of the policy: %v", bad)
	}
	if p.Config["limits.containers"] != "3" || p.Config["limits.memory"] != "2GiB" {
		t.Errorf("limits = %q, %q; want them put back from the spec", p.Config["limits.containers"], p.Config["limits.memory"])
	}
}

// A repair keeps the operator's limits: only a missing limit is put back.
func TestEnsureKeepsCustomLimits(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.d.SetProjectConfig("alice", "limits.containers", "7")
	if _, err := Ensure(ctx, w.admin, w.st, Spec{Project: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	p, _ := w.admin.Project(ctx, "alice")
	if p.Config["limits.containers"] != "7" || p.Config["limits.memory"] != "2GiB" {
		t.Fatalf("limits = %q, %q; want 7, 2GiB", p.Config["limits.containers"], p.Config["limits.memory"])
	}
}

func TestEnsureReplacesAWidenedCertificate(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	certs, _ := w.admin.Certificates(ctx)
	// Someone re-added alice's certificate without the restriction.
	w.admin.DeleteCertificate(ctx, certs[0].Fingerprint)
	pemBytes, _ := os.ReadFile(filepath.Join(w.st.Dir, "alice", incus.CertFile))
	_, der, _ := Fingerprint(pemBytes)
	if err := w.admin.AddCertificate(ctx, incus.Certificate{Name: "lxc-ui-alice", Type: "client", Restricted: false,
		Certificate: b64(der)}); err != nil {
		t.Fatal(err)
	}
	if steps := w.ensure(t, "alice"); changed(steps) != 1 {
		t.Fatalf("steps = %+v", steps)
	}
	certs, _ = w.admin.Certificates(ctx)
	if len(certs) != 1 || !certs[0].Restricted || !reflect.DeepEqual(certs[0].Projects, []string{"alice"}) {
		t.Fatalf("trust store after repair = %+v", certs)
	}
}

func TestTenantsGetSeparateBridges(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.ensure(t, "bob")
	a, _ := w.admin.Project(ctx, "alice")
	b, _ := w.admin.Project(ctx, "bob")
	na, nb := a.Config["restricted.networks.access"], b.Config["restricted.networks.access"]
	if na == "" || na == nb {
		t.Fatalf("bridges: alice %q, bob %q", na, nb)
	}
	nets, _ := w.admin.Networks(ctx)
	cidrs := map[string]string{}
	for _, n := range nets {
		if strings.HasPrefix(n.Name, NetPrefix) {
			cidrs[n.Name] = n.Config["ipv4.address"]
			if n.Config["security.acls"] != ACLName || n.Config["security.acls.default.egress.action"] != "allow" || n.Config["ipv6.address"] != "none" {
				t.Errorf("bridge %s config = %v", n.Name, n.Config)
			}
		}
	}
	if cidrs[na] == cidrs[nb] || !strings.HasPrefix(cidrs[na], "10.87.") {
		t.Fatalf("subnets = %v", cidrs)
	}
	acl, err := w.admin.NetworkACL(ctx, ACLName)
	if err != nil || len(acl.Egress) != 1 || acl.Egress[0].Action != "reject" || acl.Egress[0].Destination != Supernet {
		t.Fatalf("ACL = %+v, %v", acl, err)
	}
}

// The attack: alice's certificate against bob's project, and against the
// project policy. Every request here goes over TLS with alice's real client
// certificate, exactly as a compromised web app would send it.
func TestAliceCannotCrossIntoBobOrOutOfPolicy(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.ensure(t, "bob")
	bob := w.as(t, "bob")
	if err := bob.CreateInstance(ctx, "bob", empty("api-01", nil)); err != nil {
		t.Fatal(err)
	}
	alice := w.as(t, "alice")

	// Control: alice's certificate does work inside alice.
	if err := alice.CreateInstance(ctx, "alice", empty("web-01", nil)); err != nil {
		t.Fatalf("alice cannot use her own project: %v", err)
	}

	forbidden := map[string]func() error{
		"read bob's instance":            func() error { _, err := alice.Instance(ctx, "bob", "api-01"); return err },
		"stop bob's instance":            func() error { return alice.SetState(ctx, "bob", "api-01", "stop", true) },
		"delete bob's instance":          func() error { return alice.DeleteInstance(ctx, "bob", "api-01") },
		"snapshot bob's instance":        func() error { return alice.CreateSnapshot(ctx, "bob", "api-01", "x") },
		"create in bob":                  func() error { return alice.CreateInstance(ctx, "bob", empty("evil", nil)) },
		"create in default":              func() error { return alice.CreateInstance(ctx, "default", empty("evil", nil)) },
		"read bob's project":             func() error { _, err := alice.Project(ctx, "bob"); return err },
		"read bob's profile":             func() error { _, err := alice.Profile(ctx, "bob", "default"); return err },
		"list every project's instances": func() error { _, err := alice.AllInstances(ctx); return err },
		"create a project":               func() error { return alice.CreateProject(ctx, incus.Project{Name: "mine"}) },
		"unrestrict own project":         func() error { return alice.UpdateProjectConfig(ctx, "alice", map[string]string{"restricted": "false"}) },
		"raise own limits": func() error {
			return alice.UpdateProjectConfig(ctx, "alice", map[string]string{"limits.containers": "999"})
		},
		"delete bob's project": func() error { return alice.DeleteProject(ctx, "bob") },
		"add a certificate": func() error {
			return alice.AddCertificate(ctx, incus.Certificate{Name: "x", Type: "client", Certificate: "AAAA"})
		},
		"revoke bob's certificate": func() error { cs, _ := alice.Certificates(ctx); return alice.DeleteCertificate(ctx, cs[0].Fingerprint) },
		"create a network":         func() error { return alice.CreateNetwork(ctx, incus.Network{Name: "evil0", Type: "bridge"}) },
		"privileged container": func() error {
			return alice.CreateInstance(ctx, "alice", empty("evil", map[string]string{"security.privileged": "true"}))
		},
		"container sharing the default uid map": func() error {
			return alice.CreateInstance(ctx, "alice", empty("evil", map[string]string{"security.idmap.isolated": "false"}))
		},
		"nested container": func() error {
			return alice.CreateInstance(ctx, "alice", empty("evil", map[string]string{"security.nesting": "true"}))
		},
		"raw.lxc config": func() error {
			return alice.CreateInstance(ctx, "alice", empty("evil", map[string]string{"raw.lxc": "lxc.mount.entry=/ mnt none bind 0 0"}))
		},
		"host path / as a disk": func() error {
			p := empty("evil", nil)
			p.Devices = map[string]map[string]string{"host": {"type": "disk", "source": "/", "path": "/mnt/host"}}
			return alice.CreateInstance(ctx, "alice", p)
		},
		"NIC on bob's bridge": func() error {
			b, _ := w.admin.Project(ctx, "bob")
			p := empty("evil", nil)
			p.Devices = map[string]map[string]string{"eth1": {"type": "nic", "name": "eth1", "network": b.Config["restricted.networks.access"]}}
			return alice.CreateInstance(ctx, "alice", p)
		},
		"raw block device": func() error {
			p := empty("evil", nil)
			p.Devices = map[string]map[string]string{"sda": {"type": "unix-block", "source": "/dev/sda"}}
			return alice.CreateInstance(ctx, "alice", p)
		},
		"default profile made privileged": func() error {
			return alice.PutProfile(ctx, "alice", "default", incus.Profile{Config: map[string]string{"security.privileged": "true"}})
		},
	}
	// Reaching outside the certificate's project is a 403. Breaking the
	// project's own policy is refused with the rule named in the message;
	// Incus reports those with code 500.
	policy := map[string]string{
		"privileged container": "Privileged containers are forbidden", "container sharing the default uid map": "Non-isolated containers are forbidden",
		"nested container": "nesting is forbidden", "raw.lxc config": "low-level config", "host path / as a disk": "not backed by a pool",
		"NIC on bob's bridge": "Network not allowed in project", "raw block device": "are forbidden", "default profile made privileged": "forbidden",
	}
	for name, attack := range forbidden {
		err := attack()
		rule, isPolicy := policy[name]
		switch {
		case err == nil:
			t.Errorf("%s: succeeded", name)
		case !incus.IsRefused(err):
			t.Errorf("%s: failed, but the daemon did not refuse it: %v", name, err)
		case isPolicy && !strings.Contains(err.Error(), rule):
			t.Errorf("%s: refused without naming the rule %q: %v", name, rule, err)
		case !isPolicy && !incus.IsForbidden(err):
			t.Errorf("%s: refused, but not with 403: %v", name, err)
		}
	}
	// A list in someone else's project shows nothing, by error or by being empty.
	if list, err := alice.Instances(ctx, "bob"); err == nil && len(list) != 0 {
		t.Errorf("alice lists bob's instances: %v", list)
	}
	if ps, err := alice.Projects(ctx); err != nil || len(ps) != 1 || ps[0].Name != "alice" {
		t.Errorf("alice sees projects %+v, %v", ps, err)
	}
	// Nothing leaked into existence.
	if got := w.d.InstanceNames("alice"); !reflect.DeepEqual(got, []string{"web-01"}) {
		t.Errorf("alice's instances = %v", got)
	}
	if got := w.d.InstanceNames("bob"); !reflect.DeepEqual(got, []string{"api-01"}) {
		t.Errorf("bob's instances = %v", got)
	}
	if got := w.d.ProjectNames(); !reflect.DeepEqual(got, []string{"alice", "bob", "default"}) {
		t.Errorf("projects = %v", got)
	}
}

func TestACertificateOutsideTheTrustStoreGetsNothing(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	certs, _ := w.admin.Certificates(ctx)
	alice := w.as(t, "alice")
	if err := w.admin.DeleteCertificate(ctx, certs[0].Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Instances(ctx, "alice"); !incus.IsForbidden(err) {
		t.Fatalf("revoked certificate still works: %v", err)
	}
}

func TestContainersGetDistinctUIDRanges(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.ensure(t, "bob")
	seen := map[int64]string{}
	for _, c := range []struct{ project, name string }{{"alice", "web-01"}, {"alice", "db-01"}, {"bob", "api-01"}} {
		api := w.as(t, c.project)
		p := empty(c.name, nil)
		p.Start = true
		if err := api.CreateInstance(ctx, c.project, p); err != nil {
			t.Fatal(err)
		}
		in, err := api.Instance(ctx, c.project, c.name)
		if err != nil || in.UIDBase < 1000000 {
			t.Fatalf("%s: uid base %d, %v", c.name, in.UIDBase, err)
		}
		if other, dup := seen[in.UIDBase]; dup {
			t.Fatalf("%s and %s share uid base %d", c.name, other, in.UIDBase)
		}
		seen[in.UIDBase] = c.name
	}
}

func TestRemoveDeletesEverythingAndIsIdempotent(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	w.ensure(t, "bob")
	bob := w.as(t, "bob").InProject("bob")
	if err := bob.Launch(ctx, "api-01", "debian/13", 512<<20, "bob@example.com", incus.NIC{}); err != nil {
		t.Fatal(err)
	}
	if err := bob.Launch(ctx, "cache-01", "alpine/3.22", 512<<20, "bob@example.com", incus.NIC{}); err != nil {
		t.Fatal(err)
	}
	if err := bob.Snapshot(ctx, "api-01", "before-upgrade"); err != nil {
		t.Fatal(err)
	}

	// The preview names what will be lost and touches nothing.
	steps, err := Remove(ctx, w.admin, w.st, "bob", false, true)
	if err != nil {
		t.Fatal(err)
	}
	text := ""
	destroy := 0
	for _, s := range steps {
		text += s.Verb + " " + s.What + "\n"
		if s.Destroy {
			destroy++
		}
	}
	for _, want := range []string{"2 containers: api-01 (running), cache-01 (running)", "1 snapshot, 12 MiB", "project bob", "client certificate bob", "bridge lxt2"} {
		if !strings.Contains(text, want) {
			t.Errorf("preview lacks %q:\n%s", want, text)
		}
	}
	if destroy != 3 {
		t.Errorf("preview marks %d destructive steps, want 3", destroy)
	}
	if got := w.d.InstanceNames("bob"); len(got) != 2 {
		t.Fatalf("dry run deleted instances: %v", got)
	}

	if _, err := Remove(ctx, w.admin, w.st, "bob", false, false); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := w.d.ProjectNames(); !reflect.DeepEqual(got, []string{"alice", "default"}) {
		t.Errorf("projects after removal = %v", got)
	}
	if got := w.d.CertNames(); !reflect.DeepEqual(got, []string{"lxc-ui-alice"}) {
		t.Errorf("trust store after removal = %v", got)
	}
	if _, err := os.Stat(filepath.Join(w.st.Dir, "bob")); !os.IsNotExist(err) {
		t.Error("bob's certificate files survived")
	}
	nets, _ := w.admin.Networks(ctx)
	for _, n := range nets {
		if n.Config[NetOwnerKey] == "bob" {
			t.Errorf("bob's bridge %s survived", n.Name)
		}
	}
	// alice is untouched.
	if _, err := w.as(t, "alice").Instances(ctx, "alice"); err != nil {
		t.Errorf("removing bob broke alice: %v", err)
	}
	steps, err = Remove(ctx, w.admin, w.st, "bob", false, false)
	if err != nil || changed(steps) != 0 {
		t.Fatalf("second removal: %+v, %v", steps, err)
	}
	// A freed bridge slot is reused.
	w.ensure(t, "carol")
	c, _ := w.admin.Project(ctx, "carol")
	if c.Config["restricted.networks.access"] != "lxt2" {
		t.Errorf("carol's bridge = %q, want the freed lxt2", c.Config["restricted.networks.access"])
	}
}

func TestRemoveRefusesReservedNames(t *testing.T) {
	w := newWorld(t)
	for _, p := range []string{"default", "../x", ""} {
		if _, err := Remove(ctx, w.admin, w.st, p, false, false); err == nil {
			t.Errorf("Remove(%q) accepted", p)
		}
	}
}

func TestLANGrantWidensAccessOnlyWhenRecorded(t *testing.T) {
	w := newWorld(t)
	w.ensure(t, "alice")
	if err := w.admin.CreateNetwork(ctx, incus.Network{Name: lan.Network, Type: "macvlan", Config: map[string]string{"parent": "eth0"}}); err != nil {
		t.Fatal(err)
	}
	c := lan.Config{Interface: "eth0", Subnet: "192.168.1.0/24", HostAddress: "192.168.1.10", Gateway: "192.168.1.1",
		DNS: []string{"192.168.1.1"}, Range: "192.168.1.224/27"}
	keys := c.ProjectKeys("192.168.1.224/28")
	steps, err := Ensure(ctx, w.admin, w.st, Spec{Project: "alice", LAN: keys}, false)
	if err != nil || changed(steps) != 1 {
		t.Fatalf("grant: %v %+v", err, steps)
	}
	p, _ := w.admin.Project(ctx, "alice")
	if got := p.Config["restricted.networks.access"]; !strings.HasSuffix(got, ","+lan.Network) {
		t.Fatalf("access = %q", got)
	}
	if bad := CheckPolicy(p, keys); len(bad) != 0 {
		t.Fatalf("a granted project violates its policy: %v", bad)
	}
	// Without the operator's record, the same project is out of policy.
	if bad := CheckPolicy(p, nil); len(bad) == 0 {
		t.Fatal("LAN access without a grant passed the policy check")
	}
	// The tenant's own certificate can now attach a NIC to the LAN.
	a := w.as(t, "alice")
	post := empty("lan-01", nil)
	post.Devices = map[string]map[string]string{"eth0": {"type": "nic", "name": "eth0", "network": lan.Network}}
	if err := a.CreateInstance(ctx, "alice", post); err != nil {
		t.Fatalf("LAN NIC refused: %v", err)
	}
	a.DeleteInstance(ctx, "alice", "lan-01")

	// Revoke: back to the bridge alone, every LAN key cleared.
	if _, err := Ensure(ctx, w.admin, w.st, Spec{Project: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	p, _ = w.admin.Project(ctx, "alice")
	if strings.Contains(p.Config["restricted.networks.access"], lan.Network) || p.Config[lan.KeyRange] != "" {
		t.Fatalf("after revoke: %v", p.Config)
	}
	if bad := CheckPolicy(p, nil); len(bad) != 0 {
		t.Fatalf("revoked project: %v", bad)
	}
	if err := a.CreateInstance(ctx, "alice", post); err == nil {
		t.Fatal("a revoked tenant attached a NIC to the LAN")
	}
}
