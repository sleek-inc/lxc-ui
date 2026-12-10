// Package config is the one file both binaries read: /etc/lxc-ui/config.json.
// lxc-uictl writes it during install, root owns it, and lxc-ui can only read
// it. It holds no secret.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/sleek-inc/lxc-ui/internal/limits"
)

// Fixed paths of an installed machine.
const (
	Path           = "/etc/lxc-ui/config.json"
	DefaultMap     = "/etc/lxc-ui/tenants.map"
	DefaultPin     = "/etc/lxc-ui/incus-server.crt"
	DefaultTenants = "/var/lib/lxc-ui/tenants"
	DefaultAudit   = "/var/log/lxc-ui/audit.log"
	DefaultIncus   = "https://127.0.0.1:8443"
	Socket         = "/run/lxc-ui/http.sock"
)

// File is the config file.
type File struct {
	// Hostname the console is served on, such as lxc.example.com.
	Hostname string `json:"hostname"`
	// TeamDomain is the Access team's domain, such as
	// example.cloudflareaccess.com. Tokens must be issued by it.
	TeamDomain string `json:"team_domain"`
	// Audience is the Access application's AUD tag.
	Audience string `json:"audience"`

	IncusURL        string `json:"incus_url"`
	IncusServerCert string `json:"incus_server_cert"`
	TenantsMap      string `json:"tenants_map"`
	TenantsDir      string `json:"tenants_dir"`
	AuditLog        string `json:"audit_log"`

	// Images a tenant may launch, as aliases on images.linuxcontainers.org.
	Images []string `json:"images"`
	// MemoryOptions the launch form offers, such as "512MiB".
	MemoryOptions []string `json:"memory_options"`
}

// Defaults fills every field that has a fixed value on an installed machine.
func Defaults() File {
	return File{
		IncusURL: DefaultIncus, IncusServerCert: DefaultPin, TenantsMap: DefaultMap, TenantsDir: DefaultTenants, AuditLog: DefaultAudit,
		Images: []string{"ubuntu/24.04", "ubuntu/26.04", "debian/13", "alpine/3.25", "fedora/45",
			"archlinux", "rockylinux/10", "almalinux/10", "opensuse/16.1"},
		MemoryOptions: []string{"512MiB", "1GiB", "2GiB", "4GiB"},
	}
}

// Issuer is the iss claim Access puts in its tokens.
func (f File) Issuer() string { return "https://" + f.TeamDomain }

// Memory returns the memory options in bytes.
func (f File) Memory() ([]int64, error) {
	out := make([]int64, 0, len(f.MemoryOptions))
	for _, m := range f.MemoryOptions {
		b, err := limits.ParseSize(m)
		if err != nil || b <= 0 {
			return nil, fmt.Errorf("memory_options: %q is not a size", m)
		}
		out = append(out, b)
	}
	return out, nil
}

func hostname(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, "/:@ ?#") || !strings.Contains(s, ".") || s != strings.ToLower(s) {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// ValidHostname reports whether s is a plain lowercase DNS name.
func ValidHostname(s string) bool { return hostname(s) }

func imageAlias(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '/' || s[len(s)-1] == '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '/' && c != '.' && c != '-' {
			return false
		}
	}
	return !strings.Contains(s, "//") && !strings.Contains(s, "..")
}

// Validate refuses a config the app could not run safely on.
func (f File) Validate() error {
	var bad []string
	if !hostname(f.Hostname) {
		bad = append(bad, "hostname must be a plain DNS name such as lxc.example.com")
	}
	if !hostname(f.TeamDomain) {
		bad = append(bad, "team_domain must be a plain DNS name such as example.cloudflareaccess.com")
	}
	if len(f.Audience) < 16 || strings.ContainsAny(f.Audience, " \t\n") {
		bad = append(bad, "audience must be the Access application's AUD tag")
	}
	// The daemon is only ever reached on loopback. A config that points
	// anywhere else is refused, not followed.
	u, err := url.Parse(f.IncusURL)
	if err != nil || u.Scheme != "https" || u.Port() == "" || strings.Trim(u.Path, "/") != "" {
		bad = append(bad, "incus_url must look like https://127.0.0.1:8443")
	} else if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		bad = append(bad, "incus_url must be a loopback address")
	}
	for name, p := range map[string]string{"incus_server_cert": f.IncusServerCert, "tenants_map": f.TenantsMap, "tenants_dir": f.TenantsDir, "audit_log": f.AuditLog} {
		if !strings.HasPrefix(p, "/") {
			bad = append(bad, name+" must be an absolute path")
		}
	}
	if len(f.Images) == 0 {
		bad = append(bad, "images must list at least one alias")
	}
	for _, img := range f.Images {
		if !imageAlias(img) {
			bad = append(bad, fmt.Sprintf("images: %q is not an image alias", img))
		}
	}
	if len(f.MemoryOptions) == 0 {
		bad = append(bad, "memory_options must list at least one size")
	} else if _, err := f.Memory(); err != nil {
		bad = append(bad, err.Error())
	}
	if len(bad) > 0 {
		return errors.New("config: " + strings.Join(bad, "; "))
	}
	return nil
}

// Load reads and validates a config file. Unknown keys are an error, so a
// typo cannot silently drop a setting.
func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("config %s: %v", path, err)
	}
	if err := f.Validate(); err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Marshal renders the file for writing.
func (f File) Marshal() []byte {
	b, _ := json.MarshalIndent(f, "", "  ")
	return append(b, '\n')
}
