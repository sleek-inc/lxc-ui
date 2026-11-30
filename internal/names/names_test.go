package names

import (
	"strings"
	"testing"
)

func TestInstance(t *testing.T) {
	good := []string{"a", "web-01", "db", "build-tmp", "x" + strings.Repeat("a", 30)}
	for _, n := range good {
		if err := Instance(n); err != nil {
			t.Errorf("Instance(%q) = %v, want nil", n, err)
		}
	}
	bad := []string{
		"", "1web", "-web", "web-", "Web", "web_01", "web 01", "web/01", "web.01",
		"x; rm -rf /", "../etc", "web\n", "wéb", "x" + strings.Repeat("a", 31),
		"web%2f", "web?project=bob", "web#", "\x00",
	}
	for _, n := range bad {
		if err := Instance(n); err == nil {
			t.Errorf("Instance(%q) = nil, want error", n)
		}
	}
}

func TestSnapshot(t *testing.T) {
	for _, n := range []string{"snap0", "before-upgrade", "2026-11-30", "a"} {
		if err := Snapshot(n); err != nil {
			t.Errorf("Snapshot(%q) = %v", n, err)
		}
	}
	for _, n := range []string{"", "-a", "a-", "a/b", "A", "a b", "a..b", strings.Repeat("a", 32)} {
		if err := Snapshot(n); err == nil {
			t.Errorf("Snapshot(%q) = nil, want error", n)
		}
	}
}

func TestProject(t *testing.T) {
	for _, n := range []string{"alice", "team-42", "a"} {
		if err := Project(n); err != nil {
			t.Errorf("Project(%q) = %v", n, err)
		}
	}
	for _, n := range []string{"", "default", "Alice", "9lives", "a_b", "a-", "lxcui-canary-a", "lxcui-canary-b",
		strings.Repeat("a", 31), "a/b", "a?b"} {
		if err := Project(n); err == nil {
			t.Errorf("Project(%q) = nil, want error", n)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	cases := map[string]string{
		"alice@example.com":       "alice@example.com",
		"Alice@Example.COM":       "alice@example.com",
		"a.b+tag@sub.example.org": "a.b+tag@sub.example.org",
	}
	for in, want := range cases {
		got, err := NormalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "alice", "@example.com", "alice@", "a@b@c.com", "alice @example.com",
		" alice@example.com", "alice@example", "alice@.com", "alice@example..com", "al\tice@example.com",
		"alice@example.com\n", "alice@exa mple.com", "a,b@example.com", "#alice@example.com",
		strings.Repeat("a", 250) + "@example.com"} {
		if got, err := NormalizeEmail(in); err == nil {
			t.Errorf("NormalizeEmail(%q) = %q, want error", in, got)
		}
	}
}

func TestProjectFromEmail(t *testing.T) {
	cases := map[string]string{
		"alice@example.com":     "alice",
		"Bob.Smith@example.com": "bob-smith",
		"a.b+tag@example.com":   "a-b-tag",
		"42@example.com":        "t-42",
		"__x__@example.com":     "x",
		"default@example.com":   "t-default",
		"averyveryverylongmailboxnamethatgoeson@example.com": "averyveryverylongmailboxnameth",
	}
	for in, want := range cases {
		got, err := ProjectFromEmail(in)
		if err != nil || got != want {
			t.Errorf("ProjectFromEmail(%q) = %q, %v; want %q", in, got, err, want)
		}
		if err == nil {
			if perr := Project(got); perr != nil {
				t.Errorf("ProjectFromEmail(%q) = %q which is not a valid project: %v", in, got, perr)
			}
		}
	}
	if _, err := ProjectFromEmail("not-an-email"); err == nil {
		t.Error("ProjectFromEmail(invalid) = nil error")
	}
}
