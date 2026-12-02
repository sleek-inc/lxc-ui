package ctl

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

// TestLiveIncus runs the tenant provisioning, the cross-tenant attacks and
// the verify canaries against a real Incus daemon. It needs root on a
// disposable machine or container where Incus is initialised with its API on
// 127.0.0.1:8443, so it only runs when asked:
//
//	LXCUI_LIVE_INCUS=1 ./ctl.test -test.run TestLiveIncus -test.v
//
// It creates the projects live-alice and live-bob and removes them again. No
// instance is ever started, so it also works where containers cannot run.
func TestLiveIncus(t *testing.T) {
	if os.Getenv("LXCUI_LIVE_INCUS") != "1" {
		t.Skip("set LXCUI_LIVE_INCUS=1, as root, on a disposable machine with Incus initialised")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	e := NewEnv("live-test")
	admin := e.Admin()

	srv, err := admin.Server(ctx)
	if err != nil {
		t.Fatalf("the Incus socket does not answer: %v", err)
	}
	t.Logf("Incus %s, core.https_address=%q", srv.Environment.ServerVersion, srv.Config["core.https_address"])
	if srv.Config["core.https_address"] != IncusAPIAddr {
		t.Fatalf("the API is not on %s", IncusAPIAddr)
	}
	if err := e.setupPin(); err != nil {
		t.Fatal(err)
	}
	pin, _ := os.ReadFile(e.P(pathPin))
	st := tenancy.Store{Dir: "/var/lib/lxc-ui/tenants", UID: -1, GID: -1}
	const alice, bob = "live-alice", "live-bob"
	cleanup := func() {
		for _, p := range []string{alice, bob} {
			if _, err := tenancy.Remove(context.Background(), admin, st, p, false, false); err != nil {
				t.Errorf("removing %s: %v", p, err)
			}
		}
	}
	cleanup()
	defer cleanup()

	// ---- provisioning, as `lxc-uictl tenant add` does it ----
	for _, p := range []string{alice, bob} {
		steps, err := tenancy.Ensure(ctx, admin, st, tenancy.Spec{Project: p, Containers: 3, Memory: "1GiB"}, false)
		for _, s := range steps {
			t.Logf("ensure %-10s changed=%-5v %s", p, s.Changed, s.What)
		}
		if err != nil {
			t.Fatalf("Ensure(%s): %v", p, err)
		}
	}
	steps, err := tenancy.Ensure(ctx, admin, st, tenancy.Spec{Project: alice, Containers: 3, Memory: "1GiB"}, false)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	for _, s := range steps {
		if s.Changed {
			t.Errorf("Ensure is not idempotent on a real daemon: %s", s.What)
		}
	}
	proj, err := admin.Project(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	if drift := tenancy.CheckPolicy(proj, nil); len(drift) > 0 {
		t.Errorf("the daemon stored a different policy than was sent: %v", drift)
	}
	t.Logf("project config as stored: %v", proj.Config)

	a, err := tenancy.Client(st, alice, e.IncusURL, pin)
	if err != nil {
		t.Fatal(err)
	}
	b, err := tenancy.Client(st, bob, e.IncusURL, pin)
	if err != nil {
		t.Fatal(err)
	}
	empty := func(name string, cfg map[string]string, devs map[string]map[string]string) incus.InstancePost {
		return emptyInstance(name, cfg, devs)
	}

	// ---- each tenant's certificate works in its own project ----
	if err := b.CreateInstance(ctx, bob, empty("api-01", nil, nil)); err != nil {
		t.Fatalf("bob cannot create an ordinary instance in his own project: %v", err)
	}
	if err := a.CreateInstance(ctx, alice, empty("web-01", nil, nil)); err != nil {
		t.Fatalf("alice cannot create an ordinary instance in her own project: %v", err)
	}
	in, err := a.Instance(ctx, alice, "web-01")
	if err != nil {
		t.Fatalf("alice cannot read her own instance: %v", err)
	}
	t.Logf("instance as decoded: status=%s type=%s memory=%d uidbase=%d isolated=%q created=%s",
		in.Status, in.Type, in.MemoryLimit, in.UIDBase, in.Config["security.idmap.isolated"], in.CreatedAt.Format(time.RFC3339))
	if in.Status != incus.StatusStopped || in.Type != "container" || in.MemoryLimit != 64<<20 || in.Config["security.idmap.isolated"] != "true" || in.CreatedAt.IsZero() {
		t.Errorf("instance decoded wrongly: %+v", in)
	}
	if list, err := a.Instances(ctx, alice); err != nil || len(list) != 1 {
		t.Errorf("alice's list: %v, %v", list, err)
	}
	if lim, err := a.InProject(alice).Limits(ctx); err != nil || lim.Instances != 3 || lim.MemoryBytes != 1<<30 {
		t.Errorf("limits read through alice's certificate: %+v, %v", lim, err)
	}

	// ---- the attacks ----
	bobNet := ""
	if p, err := admin.Project(ctx, bob); err == nil {
		bobNet = p.Config["restricted.networks.access"]
	}
	attacks := []struct {
		name string
		do   func() error
	}{
		{"read bob's instance", func() error { _, err := a.Instance(ctx, bob, "api-01"); return err }},
		{"stop bob's instance", func() error { return a.SetState(ctx, bob, "api-01", "stop", true) }},
		{"delete bob's instance", func() error { return a.DeleteInstance(ctx, bob, "api-01") }},
		{"snapshot bob's instance", func() error { return a.CreateSnapshot(ctx, bob, "api-01", "x") }},
		{"create in bob", func() error { return a.CreateInstance(ctx, bob, empty("evil", nil, nil)) }},
		{"create in default", func() error { return a.CreateInstance(ctx, "default", empty("evil", nil, nil)) }},
		{"read bob's project", func() error { _, err := a.Project(ctx, bob); return err }},
		{"read bob's profile", func() error { _, err := a.Profile(ctx, bob, "default"); return err }},
		{"list every project's instances", func() error {
			all, err := a.AllInstances(ctx)
			if err == nil && !hasOther(all, alice) {
				return &incus.Error{Code: 403, Message: "listed, but only her own"}
			}
			return err
		}},
		{"create a project", func() error { return a.CreateProject(ctx, incus.Project{Name: "live-mine"}) }},
		{"unrestrict own project", func() error { return a.UpdateProjectConfig(ctx, alice, map[string]string{"restricted": "false"}) }},
		{"raise own limits", func() error { return a.UpdateProjectConfig(ctx, alice, map[string]string{"limits.containers": "999"}) }},
		{"delete bob's project", func() error { return a.DeleteProject(ctx, bob) }},
		{"add a certificate", func() error {
			return a.AddCertificate(ctx, incus.Certificate{Name: "x", Type: "client", Certificate: "AAAA"})
		}},
		{"create a network", func() error { return a.CreateNetwork(ctx, incus.Network{Name: "evil0", Type: "bridge"}) }},
		{"privileged container", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", map[string]string{"security.privileged": "true"}, nil))
		}},
		{"container sharing the default uid map", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", map[string]string{"security.idmap.isolated": "false"}, nil))
		}},
		{"nested container", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", map[string]string{"security.nesting": "true"}, nil))
		}},
		{"raw.lxc config", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", map[string]string{"raw.lxc": "lxc.mount.entry=/ mnt none bind 0 0"}, nil))
		}},
		{"host path / as a disk", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", nil, map[string]map[string]string{"host": {"type": "disk", "source": "/", "path": "/mnt/host"}}))
		}},
		{"NIC on bob's bridge", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", nil, map[string]map[string]string{"eth1": {"type": "nic", "name": "eth1", "network": bobNet}}))
		}},
		{"raw block device", func() error {
			return a.CreateInstance(ctx, alice, empty("evil", nil, map[string]map[string]string{"sda": {"type": "unix-block", "source": "/dev/sda"}}))
		}},
		{"default profile made privileged", func() error {
			return a.PutProfile(ctx, alice, "default", incus.Profile{Config: map[string]string{"security.privileged": "true"}})
		}},
	}
	for _, at := range attacks {
		err := at.do()
		switch {
		case err == nil:
			t.Errorf("ATTACK SUCCEEDED on a real daemon: %s", at.name)
		case incus.IsRefused(err):
			t.Logf("refused  %-40s %v", at.name, err)
		default:
			t.Errorf("%s: failed, but not as a refusal: %v", at.name, err)
		}
	}
	if list, err := a.Instances(ctx, bob); err == nil && len(list) > 0 {
		t.Errorf("alice listed bob's instances: %v", list)
	} else {
		t.Logf("alice listing bob's instances: %d items, err=%v", len(list), err)
	}
	if ps, err := a.Projects(ctx); err != nil || len(ps) != 1 || ps[0].Name != alice {
		t.Errorf("alice sees projects %+v, %v", ps, err)
	}
	for _, check := range []struct{ project, name string }{{alice, "evil"}, {bob, "evil"}, {"default", "evil"}} {
		if exists(ctx, admin, check.project, check.name) {
			t.Errorf("%s/%s exists after the attacks", check.project, check.name)
		}
	}
	if !exists(ctx, admin, bob, "api-01") {
		t.Error("bob's instance is gone")
	}

	// ---- snapshots are allowed, limits are enforced ----
	if err := a.InProject(alice).Snapshot(ctx, "web-01", "snap0"); err != nil {
		t.Errorf("snapshot in a restricted project with restricted.snapshots=allow: %v", err)
	} else if in, err := a.Instance(ctx, alice, "web-01"); err != nil || len(in.Snapshots) != 1 || in.Snapshots[0].Name != "snap0" {
		t.Errorf("snapshot not decoded: %+v, %v", in.Snapshots, err)
	}
	for _, n := range []string{"two", "three"} {
		if err := a.CreateInstance(ctx, alice, empty(n, nil, nil)); err != nil {
			t.Errorf("instance %s within the limit of 3: %v", n, err)
		}
	}
	if err := a.CreateInstance(ctx, alice, empty("four", nil, nil)); !incus.IsRefused(err) {
		t.Errorf("a fourth instance in a project limited to 3: %v", err)
	} else {
		t.Logf("refused  %-40s %v", "fourth instance over limits.containers", err)
	}
	noMem := incus.InstancePost{Name: "nomem", Type: "container", Source: incus.InstanceSource{Type: "none"}}
	if err := a.DeleteInstance(ctx, alice, "three"); err != nil {
		t.Errorf("delete a stopped instance: %v", err)
	}
	if err := a.CreateInstance(ctx, alice, noMem); !incus.IsRefused(err) {
		t.Errorf("an instance without limits.memory in a project with a memory limit: %v", err)
	} else {
		t.Logf("refused  %-40s %v", "instance without limits.memory", err)
	}

	// ---- an instance from the public image server, created but not started ----
	// This needs the network and an image unpacker, so its outcome is
	// reported and does not fail the test.
	img := incus.InstancePost{Name: "from-image", Type: "container", Profiles: []string{"default"},
		Source: incus.InstanceSource{Type: "image", Server: incus.ImageServer, Protocol: incus.ImageProtocol, Alias: "alpine/3.22"},
		Config: map[string]string{"limits.memory": "64MiB", incus.KeyImage: "alpine/3.22"}}
	if err := a.CreateInstance(ctx, alice, img); err != nil {
		t.Logf("IMAGE: creating an instance from images:alpine/3.22 with alice's certificate failed: %v", err)
	} else if in, err := a.Instance(ctx, alice, "from-image"); err != nil {
		t.Errorf("IMAGE: created, but cannot be read back: %v", err)
	} else {
		t.Logf("IMAGE: created from images:alpine/3.22 with alice's restricted certificate: status=%s image=%q uidbase=%d", in.Status, in.Image, in.UIDBase)
	}

	// ---- the verify canaries, exactly as `lxc-uictl verify` runs them ----
	v := &verifier{ctx: ctx, e: e}
	out := v.runCanaries()
	t.Logf("canaries: setupErr=%v read=%q privileged=%q hostDir=%q", out.setupErr, out.read, out.privileged, out.hostDir)
	if out.setupErr != nil || out.read != "" || out.privileged != "" || out.hostDir != "" {
		t.Errorf("the canary checks do not pass on a real daemon")
	}
	projects, _ := admin.Projects(ctx)
	for _, p := range projects {
		if strings.Contains(p.Name, "canary") {
			t.Errorf("canary project %s survived", p.Name)
		}
	}

	// ---- removal, as `lxc-uictl tenant remove` does it ----
	rm, err := tenancy.Remove(ctx, admin, st, bob, false, false)
	for _, s := range rm {
		t.Logf("remove %-10s changed=%-5v %s", bob, s.Changed, s.What)
	}
	if err != nil {
		t.Fatalf("Remove(%s): %v", bob, err)
	}
	if _, err := admin.Project(ctx, bob); !incus.IsNotFound(err) {
		t.Errorf("bob's project after removal: %v", err)
	}
	if _, err := b.Instances(ctx, bob); err == nil {
		t.Error("bob's revoked certificate still works")
	} else {
		t.Logf("bob's revoked certificate: %v", err)
	}
	nets, _ := admin.Networks(ctx)
	var left []string
	for _, n := range nets {
		if n.Config[tenancy.NetOwnerKey] == bob {
			left = append(left, n.Name)
		}
	}
	if len(left) > 0 {
		t.Errorf("bob's bridge survived: %v", left)
	}
	// bob's certificate is gone from the trust store; alice's is still there.
	certs, _ := admin.Certificates(ctx)
	seen := map[string]bool{}
	for _, c := range certs {
		seen[c.Name] = true
	}
	if seen[tenancy.CertPrefix+bob] || !seen[tenancy.CertPrefix+alice] {
		t.Errorf("trust store after removing bob: %v", seen)
	}
}

func hasOther(list []incus.Instance, project string) bool {
	for _, i := range list {
		if i.Project != project {
			return true
		}
	}
	return false
}
