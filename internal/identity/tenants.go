package identity

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/sleek-inc/lxc-ui/internal/names"
)

const maxMapSize = 1 << 20

// TenantMap is the root-owned file that maps each email to its one project:
//
//	# email project
//	alice@example.com alice
//
// It is re-read whenever the file changes, so removing a line locks that
// person out on their next request. A file that cannot be read, is writable
// by anyone but its owner, has a malformed line, or lists an email twice
// refuses everyone until it is repaired.
type TenantMap struct {
	path string

	mu      sync.Mutex
	stat    os.FileInfo
	byEmail map[string]string
	err     error
}

// NewTenantMap does not read the file until the first lookup.
func NewTenantMap(path string) *TenantMap { return &TenantMap{path: path} }

// Project returns the project for an already normalised email.
func (t *TenantMap) Project(email string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reload()
	if t.err != nil {
		return "", t.err
	}
	p, ok := t.byEmail[email]
	if !ok || email == "" {
		return "", ErrNoTenant
	}
	return p, nil
}

// Entries returns a copy of the whole map, for the admin tooling.
func (t *TenantMap) Entries() (map[string]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reload()
	if t.err != nil {
		return nil, t.err
	}
	out := make(map[string]string, len(t.byEmail))
	for k, v := range t.byEmail {
		out[k] = v
	}
	return out, nil
}

func (t *TenantMap) reload() {
	fi, err := os.Stat(t.path)
	if err != nil {
		t.stat, t.byEmail = nil, nil
		t.err = fmt.Errorf("%w: %v", ErrTenantMap, err)
		return
	}
	if t.stat != nil && os.SameFile(t.stat, fi) && t.stat.ModTime().Equal(fi.ModTime()) &&
		t.stat.Size() == fi.Size() && t.stat.Mode() == fi.Mode() {
		return
	}
	t.stat = fi
	t.byEmail, t.err = loadTenantMap(t.path, fi)
}

func loadTenantMap(path string, fi os.FileInfo) (map[string]string, error) {
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrTenantMap, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: %s is writable by group or others (mode %04o)", ErrTenantMap, path, fi.Mode().Perm())
	}
	if fi.Size() > maxMapSize {
		return nil, fmt.Errorf("%w: %s is too large", ErrTenantMap, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTenantMap, err)
	}
	m, err := ParseTenantMap(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrTenantMap, path, err)
	}
	return m, nil
}

// ParseTenantMap parses the file format. It is strict: one bad line makes the
// whole file invalid.
func ParseTenantMap(data []byte) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want \"email project\"", n)
		}
		email, err := names.NormalizeEmail(f[0])
		if err != nil || email != f[0] {
			return nil, fmt.Errorf("line %d: %q is not a lowercase email address", n, f[0])
		}
		if err := names.Project(f[1]); err != nil {
			return nil, fmt.Errorf("line %d: project %q: %v", n, f[1], err)
		}
		if _, dup := m[email]; dup {
			return nil, fmt.Errorf("line %d: %s is listed twice; an email maps to exactly one project", n, email)
		}
		m[email] = f[1]
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return m, nil
}

// FormatTenantMap renders a map in the file format, sorted by email.
func FormatTenantMap(m map[string]string) []byte {
	emails := make([]string, 0, len(m))
	for e := range m {
		emails = append(emails, e)
	}
	sortStrings(emails)
	var b bytes.Buffer
	b.WriteString("# lxc-ui tenant map: one \"email project\" per line.\n# Managed by lxc-uictl. Do not edit by hand.\n")
	for _, e := range emails {
		fmt.Fprintf(&b, "%s %s\n", e, m[e])
	}
	return b.Bytes()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
