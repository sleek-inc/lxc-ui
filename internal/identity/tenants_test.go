package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeMap(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestTenantMapLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tenants.map")
	writeMap(t, p, "# email project\nalice@example.com alice\n\nbob@example.com\tbob\ncarol@example.com alice\n", 0o640)
	m := NewTenantMap(p)
	for email, want := range map[string]string{
		"alice@example.com": "alice", "bob@example.com": "bob", "carol@example.com": "alice",
	} {
		got, err := m.Project(email)
		if err != nil || got != want {
			t.Errorf("Project(%q) = %q, %v; want %q", email, got, err, want)
		}
	}
	for _, email := range []string{"mallory@example.com", "", "alice", "ALICE@example.com", "alice@example.com ", "alice@example.co"} {
		if got, err := m.Project(email); !errors.Is(err, ErrNoTenant) {
			t.Errorf("Project(%q) = %q, %v; want ErrNoTenant", email, got, err)
		}
	}
}

// An address listed twice has no single project, so nobody gets in until the
// operator repairs the file.
func TestTenantMapDuplicateEmailRefusesEveryone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tenants.map")
	writeMap(t, p, "alice@example.com alice\nbob@example.com bob\nalice@example.com bob\n", 0o640)
	m := NewTenantMap(p)
	for _, e := range []string{"alice@example.com", "bob@example.com"} {
		if got, err := m.Project(e); !errors.Is(err, ErrTenantMap) {
			t.Errorf("Project(%q) = %q, %v; want ErrTenantMap", e, got, err)
		}
	}
}

func TestTenantMapRejectsBadFiles(t *testing.T) {
	for name, body := range map[string]string{
		"three fields":     "alice@example.com alice extra\n",
		"one field":        "alice@example.com\n",
		"bad email":        "alice alice\n",
		"uppercase email":  "Alice@example.com alice\n",
		"bad project":      "alice@example.com Alice\n",
		"reserved project": "alice@example.com default\n",
		"canary project":   "alice@example.com lxcui-canary-a\n",
		"path project":     "alice@example.com ../bob\n",
	} {
		p := filepath.Join(t.TempDir(), "tenants.map")
		writeMap(t, p, "bob@example.com bob\n"+body, 0o640)
		if got, err := NewTenantMap(p).Project("bob@example.com"); !errors.Is(err, ErrTenantMap) {
			t.Errorf("%s: Project = %q, %v; want ErrTenantMap", name, got, err)
		}
	}
}

func TestTenantMapMissingFileRefuses(t *testing.T) {
	m := NewTenantMap(filepath.Join(t.TempDir(), "nope"))
	if _, err := m.Project("alice@example.com"); !errors.Is(err, ErrTenantMap) {
		t.Fatalf("error = %v, want ErrTenantMap", err)
	}
}

// The app runs as lxcui. If lxcui's group or anyone else could write the map,
// a compromised app could remap itself into another project.
func TestTenantMapRefusesWritableFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o660, 0o646, 0o666} {
		p := filepath.Join(t.TempDir(), "tenants.map")
		writeMap(t, p, "alice@example.com alice\n", mode)
		if _, err := NewTenantMap(p).Project("alice@example.com"); !errors.Is(err, ErrTenantMap) {
			t.Errorf("mode %o: error = %v, want ErrTenantMap", mode, err)
		}
	}
}

func TestTenantMapReloadsOnChange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tenants.map")
	writeMap(t, p, "alice@example.com alice\nbob@example.com bob\n", 0o640)
	m := NewTenantMap(p)
	if _, err := m.Project("bob@example.com"); err != nil {
		t.Fatal(err)
	}
	// Removal takes effect on the very next request. The file is replaced by
	// rename, the way lxc-uictl writes it.
	tmp := p + ".new"
	writeMap(t, tmp, "alice@example.com alice\n", 0o640)
	if err := os.Chtimes(tmp, time.Now().Add(time.Hour), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Project("bob@example.com"); !errors.Is(err, ErrNoTenant) {
		t.Fatalf("after removal: error = %v, want ErrNoTenant", err)
	}
	if got, err := m.Project("alice@example.com"); err != nil || got != "alice" {
		t.Fatalf("alice after reload: %q, %v", got, err)
	}
	// A file that turns bad refuses everyone; a repaired file recovers.
	writeMap(t, p, "garbage\n", 0o640)
	os.Chtimes(p, time.Now().Add(2*time.Hour), time.Now().Add(2*time.Hour))
	if _, err := m.Project("alice@example.com"); !errors.Is(err, ErrTenantMap) {
		t.Fatalf("bad file: error = %v, want ErrTenantMap", err)
	}
	writeMap(t, p, "alice@example.com alice\n", 0o640)
	os.Chtimes(p, time.Now().Add(3*time.Hour), time.Now().Add(3*time.Hour))
	if got, err := m.Project("alice@example.com"); err != nil || got != "alice" {
		t.Fatalf("repaired file: %q, %v", got, err)
	}
}
