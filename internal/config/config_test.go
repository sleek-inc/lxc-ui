package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func good() File {
	f := Defaults()
	f.Hostname, f.TeamDomain, f.Audience = "lxc.example.com", "team.cloudflareaccess.com", "4f1c9a0000000000000000000000000000000000000000000000000000000aud"
	return f
}

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, good().Marshal(), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if f.Issuer() != "https://team.cloudflareaccess.com" || f.IncusURL != DefaultIncus {
		t.Fatalf("loaded %+v", f)
	}
	mem, err := f.Memory()
	if err != nil || len(mem) != 4 || mem[0] != 512<<20 || mem[1] != 1<<30 {
		t.Fatalf("Memory = %v, %v", mem, err)
	}
}

func TestValidateRefuses(t *testing.T) {
	for name, mut := range map[string]func(*File){
		"no hostname":          func(f *File) { f.Hostname = "" },
		"hostname with scheme": func(f *File) { f.Hostname = "https://lxc.example.com" },
		"hostname with port":   func(f *File) { f.Hostname = "lxc.example.com:443" },
		"uppercase hostname":   func(f *File) { f.Hostname = "LXC.example.com" },
		"team with scheme":     func(f *File) { f.TeamDomain = "https://team.cloudflareaccess.com" },
		"no audience":          func(f *File) { f.Audience = "" },
		"incus over http":      func(f *File) { f.IncusURL = "http://127.0.0.1:8443" },
		"incus not loopback":   func(f *File) { f.IncusURL = "https://10.0.0.5:8443" },
		"incus on all addrs":   func(f *File) { f.IncusURL = "https://0.0.0.0:8443" },
		"incus by name":        func(f *File) { f.IncusURL = "https://incus.example.com:8443" },
		"incus with a path":    func(f *File) { f.IncusURL = "https://127.0.0.1:8443/1.0" },
		"relative map path":    func(f *File) { f.TenantsMap = "tenants.map" },
		"no images":            func(f *File) { f.Images = nil },
		"image is a URL":       func(f *File) { f.Images = []string{"https://evil.example/x"} },
		"image with a remote":  func(f *File) { f.Images = []string{"evil:debian/13"} },
		"image with dotdot":    func(f *File) { f.Images = []string{"debian/../x"} },
		"no memory options":    func(f *File) { f.MemoryOptions = nil },
		"memory percentage":    func(f *File) { f.MemoryOptions = []string{"50%"} },
		"memory zero":          func(f *File) { f.MemoryOptions = []string{"0"} },
	} {
		f := good()
		mut(&f)
		if err := f.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("good config refused: %v", err)
	}
	f := good()
	f.IncusURL = "https://[::1]:8443"
	if err := f.Validate(); err != nil {
		t.Errorf("IPv6 loopback refused: %v", err)
	}
}

func TestLoadRejectsUnknownKeysAndMissingFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	body := strings.Replace(string(good().Marshal()), `"hostname"`, `"skip_jwt_check": true, "hostname"`, 1)
	os.WriteFile(p, []byte(body), 0o640)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "skip_jwt_check") {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := Load(p + ".nope"); err == nil {
		t.Fatal("missing file loaded")
	}
	os.WriteFile(p, []byte("{"), 0o640)
	if _, err := Load(p); err == nil {
		t.Fatal("truncated file loaded")
	}
}
