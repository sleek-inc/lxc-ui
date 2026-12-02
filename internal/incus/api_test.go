package incus_test

import (
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
)

// UpdateProjectConfig changes only the keys it is given, deletes a key given
// as "", sends the ETag it read, and never PATCHes: Incus 6.0.5 answers a
// project PATCH by replacing the whole config.
func TestUpdateProjectConfigMergesThroughPUT(t *testing.T) {
	d, err := incusfake.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	admin := d.Admin()
	if err := admin.CreateProject(ctx, incus.Project{Name: "alice", Description: "kept",
		Config: map[string]string{"restricted": "true", "limits.containers": "3", "user.x": "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.UpdateProjectConfig(ctx, "alice", map[string]string{"limits.memory": "2GiB", "user.x": ""}); err != nil {
		t.Fatal(err)
	}
	p, err := admin.Project(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if p.Config["restricted"] != "true" || p.Config["limits.containers"] != "3" || p.Config["limits.memory"] != "2GiB" {
		t.Fatalf("config = %v; the keys not named must stay", p.Config)
	}
	if _, ok := p.Config["user.x"]; ok {
		t.Fatalf("user.x is still set: %v", p.Config)
	}
	if p.Description != "kept" {
		t.Fatalf("description = %q", p.Description)
	}
	for _, c := range d.Calls() {
		if strings.HasPrefix(c, "PATCH ") {
			t.Fatalf("sent %s", c)
		}
	}
}

// The fake's PATCH reproduces the Incus 6.0.5 behaviour this guards
// against, so the test above means something.
func TestFakePatchReplacesTheWholeConfigLikeIncus605(t *testing.T) {
	d, err := incusfake.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	admin := d.Admin()
	if err := admin.CreateProject(ctx, incus.Project{Name: "alice", Config: map[string]string{"restricted": "true"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.PatchProjectRaw("alice", map[string]string{"user.y": "1"}); err != nil {
		t.Fatal(err)
	}
	p, _ := admin.Project(ctx, "alice")
	if p.Config["restricted"] != "" || p.Config["user.y"] != "1" {
		t.Fatalf("config = %v, want only user.y", p.Config)
	}
}
