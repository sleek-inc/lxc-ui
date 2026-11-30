// Package names holds the rules for every identifier that crosses a trust
// boundary: instance, snapshot and project names, and tenant emails.
//
// Every rule is an allowlist over ASCII. A name that passes can be placed in a
// URL path segment, a file name and an Incus API path without escaping.
package names

import (
	"errors"
	"strings"
)

const (
	maxInstance = 31
	maxSnapshot = 31
	maxProject  = 30
	maxEmail    = 254

	// CanaryPrefix is reserved for the throwaway projects that
	// `lxc-uictl verify` creates. No tenant may own a project under it.
	CanaryPrefix = "lxcui-canary"
)

var (
	ErrInstance = errors.New("use lowercase letters, digits and hyphens, starting with a letter and not ending with a hyphen, 31 characters at most")
	ErrSnapshot = errors.New("use lowercase letters, digits and hyphens, starting and ending with a letter or digit, 31 characters at most")
	ErrProject  = errors.New("project names use lowercase letters, digits and hyphens, start with a letter, do not end with a hyphen, and are 30 characters at most")
	ErrReserved = errors.New("that project name is reserved")
	ErrEmail    = errors.New("not a usable email address")
)

func lower(c byte) bool { return c >= 'a' && c <= 'z' }
func digit(c byte) bool { return c >= '0' && c <= '9' }

// label reports whether s is made of [a-z0-9-] only, does not end with a
// hyphen and is between 1 and max bytes long.
func label(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !lower(c) && !digit(c) && c != '-' {
			return false
		}
	}
	return true
}

// Instance checks an instance name.
func Instance(s string) error {
	if !label(s, maxInstance) || !lower(s[0]) {
		return ErrInstance
	}
	return nil
}

// Snapshot checks a snapshot name.
func Snapshot(s string) error {
	if !label(s, maxSnapshot) || s[0] == '-' {
		return ErrSnapshot
	}
	return nil
}

// Project checks a tenant project name.
func Project(s string) error {
	if !label(s, maxProject) || !lower(s[0]) {
		return ErrProject
	}
	if s == "default" || strings.HasPrefix(s, CanaryPrefix) {
		return ErrReserved
	}
	return nil
}

// AnyProject checks a project name without the reserved-name rule. Only the
// verification suite uses it, for its canary projects.
func AnyProject(s string) error {
	if !label(s, maxProject) || !lower(s[0]) {
		return ErrProject
	}
	return nil
}

func localChar(c byte) bool {
	return lower(c) || digit(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

// NormalizeEmail lowercases an address and checks it against a conservative
// shape: one @, a plain local part, and a dotted domain. It never trims: an
// address with surrounding space is rejected, not repaired.
func NormalizeEmail(s string) (string, error) {
	if len(s) == 0 || len(s) > maxEmail {
		return "", ErrEmail
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] <= ' ' {
			return "", ErrEmail
		}
	}
	s = strings.ToLower(s)
	at := strings.IndexByte(s, '@')
	if at <= 0 || at != strings.LastIndexByte(s, '@') || at == len(s)-1 {
		return "", ErrEmail
	}
	local, domain := s[:at], s[at+1:]
	for i := 0; i < len(local); i++ {
		if !localChar(local[i]) {
			return "", ErrEmail
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", ErrEmail
	}
	for _, l := range labels {
		if !label(l, 63) || l[0] == '-' {
			return "", ErrEmail
		}
	}
	return s, nil
}

// ProjectFromEmail derives the default project name for a tenant from the
// local part of the address. The operator can override it; two addresses with
// the same local part need that.
func ProjectFromEmail(email string) (string, error) {
	e, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	local := e[:strings.IndexByte(e, '@')]
	var b strings.Builder
	dash := true // suppress leading and repeated hyphens
	for i := 0; i < len(local); i++ {
		c := local[i]
		if lower(c) || digit(c) {
			b.WriteByte(c)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	p := strings.TrimRight(b.String(), "-")
	if p == "" {
		return "", ErrEmail
	}
	if !lower(p[0]) || p == "default" || strings.HasPrefix(p, CanaryPrefix) {
		p = "t-" + p
	}
	if len(p) > maxProject {
		p = strings.TrimRight(p[:maxProject], "-")
	}
	if err := Project(p); err != nil {
		return "", err
	}
	return p, nil
}
