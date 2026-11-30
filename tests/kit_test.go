// Package tests holds checks on the files that ship beside the binaries.
package tests

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// frontmatter splits a kit file into its YAML header fields and its body.
func frontmatter(t *testing.T, path string) (map[string]string, string) {
	t.Helper()
	s := read(t, path)
	if !strings.HasPrefix(s, "---\n") {
		t.Fatalf("%s has no frontmatter", path)
	}
	head, body, ok := strings.Cut(s[4:], "\n---\n")
	if !ok {
		t.Fatalf("%s: frontmatter is not closed", path)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("%s: bad frontmatter line %q", path, line)
		}
		fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return fields, body
}

// Each command is a thin prompt around one lxc-uictl subcommand.
var commands = map[string]struct {
	sub     string // the subcommand it wraps
	allowed []string
	changes bool
}{
	"lxc-status":        {"status", []string{"Bash(sudo lxc-uictl status)"}, false},
	"lxc-verify":        {"verify", []string{"Bash(sudo lxc-uictl verify)", "Bash(sudo lxc-uictl repair:*)"}, false},
	"lxc-tenant-add":    {"tenant add", []string{"Bash(sudo lxc-uictl tenant add:*)", "Bash(sudo lxc-uictl verify)"}, true},
	"lxc-tenant-remove": {"tenant remove", []string{"Bash(sudo lxc-uictl tenant remove:*)", "Bash(sudo lxc-uictl verify)"}, true},
	"lxc-upgrade":       {"upgrade", []string{"Bash(sudo lxc-uictl upgrade:*)", "Bash(sudo lxc-uictl verify)"}, true},
}

var uictlCall = regexp.MustCompile("`sudo lxc-uictl ([a-z]+(?: (?:add|remove|list))?)")

func TestKitHasExactlyTheBlueprintsFiles(t *testing.T) {
	want := map[string]bool{"skills/lxc-ui/SKILL.md": true, "agents/lxc-ui-auditor.md": true}
	for name := range commands {
		want["commands/"+name+".md"] = true
	}
	got := map[string]bool{}
	filepath.Walk(filepath.Join("..", "kit"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(filepath.Join("..", "kit"), path)
			got[rel] = true
		}
		return nil
	})
	for f := range want {
		if !got[f] {
			t.Errorf("kit lacks %s", f)
		}
	}
	for f := range got {
		if !want[f] {
			t.Errorf("kit holds an unexpected file %s", f)
		}
	}
}

func TestEachCommandWrapsOneSubcommand(t *testing.T) {
	for name, c := range commands {
		fm, body := frontmatter(t, "kit/commands/"+name+".md")
		if fm["description"] == "" {
			t.Errorf("%s: no description", name)
		}
		// The command may run its own subcommand and the follow-up verify
		// the skill requires, and nothing else: no bare Bash, no other tool.
		got := strings.Split(fm["allowed-tools"], ", ")
		if strings.Join(got, "|") != strings.Join(c.allowed, "|") {
			t.Errorf("%s: allowed-tools = %q, want %q", name, got, c.allowed)
		}
		for _, tool := range got {
			if !strings.HasPrefix(tool, "Bash(sudo lxc-uictl ") {
				t.Errorf("%s: allows %q, which is not an lxc-uictl call", name, tool)
			}
		}
		if !strings.Contains(body, "Use the lxc-ui skill") {
			t.Errorf("%s does not load the skill", name)
		}
		if !strings.Contains(body, "`sudo lxc-uictl "+c.sub) {
			t.Errorf("%s never runs lxc-uictl %s", name, c.sub)
		}
		for _, m := range uictlCall.FindAllStringSubmatch(body, -1) {
			sub := m[1]
			ok := sub == c.sub || sub == "verify" || (name == "lxc-verify" && sub == "repair")
			if !ok {
				t.Errorf("%s runs lxc-uictl %s, which is another command's job", name, sub)
			}
		}
		if c.changes && !strings.Contains(body, "`sudo lxc-uictl verify`") {
			t.Errorf("%s changes the machine but does not run verify afterwards", name)
		}
		for _, banned := range []string{"incus ", "systemctl", "usermod", "nft ", "curl ", "| bash", "rm -"} {
			if strings.Contains(body, banned) {
				t.Errorf("%s mentions %q; commands only go through lxc-uictl", name, banned)
			}
		}
		if strings.Contains(fm["argument-hint"], "EMAIL") != strings.Contains(name, "tenant") {
			t.Errorf("%s: argument-hint = %q", name, fm["argument-hint"])
		}
	}
	// The two that change tenants preview first; removal needs the typed name.
	for _, name := range []string{"lxc-tenant-add", "lxc-tenant-remove"} {
		if _, body := frontmatter(t, "kit/commands/"+name+".md"); !strings.Contains(body, "--dry-run") {
			t.Errorf("%s does not preview with --dry-run", name)
		}
	}
	_, remove := frontmatter(t, "kit/commands/lxc-tenant-remove.md")
	for _, want := range []string{"--confirm NAME", "type the project name", "Never fill in the name yourself", "no backup"} {
		if !strings.Contains(remove, want) {
			t.Errorf("lxc-tenant-remove lacks %q", want)
		}
	}
	_, upgrade := frontmatter(t, "kit/commands/lxc-upgrade.md")
	if !strings.Contains(upgrade, "upgrade --check") {
		t.Error("lxc-upgrade does not check before upgrading")
	}
}

func TestSkillStatesTheInvariants(t *testing.T) {
	fm, body := frontmatter(t, "kit/skills/lxc-ui/SKILL.md")
	if fm["name"] != "lxc-ui" || fm["description"] == "" {
		t.Errorf("skill frontmatter = %v", fm)
	}
	for _, want := range []string{
		"Never add `lxcui` to a group or a sudo rule",
		"Never open a listening port or loosen the firewall",
		"Never set `restricted=false` or `security.privileged=true` on a tenant project",
		"Never edit by hand what `lxc-uictl` manages",
		"Run `/lxc-verify` after every change and report failures in full",
		"## When to stop and ask", "## Layout", "/usr/local/sbin/lxc-uictl", "/run/lxc-ui/http.sock",
		"No Cloudflare token is kept on this machine",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("skill lacks %q", want)
		}
	}
	for name := range commands {
		if !strings.Contains(body, "/"+name) {
			t.Errorf("skill does not mention /%s", name)
		}
	}
}

func TestAuditorIsReadOnly(t *testing.T) {
	fm, body := frontmatter(t, "kit/agents/lxc-ui-auditor.md")
	if fm["name"] != "lxc-ui-auditor" || fm["description"] == "" {
		t.Errorf("agent frontmatter = %v", fm)
	}
	for _, tool := range strings.Split(fm["tools"], ", ") {
		switch tool {
		case "Read", "Grep", "Glob", "Bash":
		default:
			t.Errorf("auditor has the tool %q, which can write", tool)
		}
	}
	block := body[strings.Index(body, "```\n")+4:]
	block = block[:strings.Index(block, "```")]
	for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
		f := strings.Fields(line)
		if f[0] == "sudo" {
			f = f[1:]
		}
		ok := false
		switch f[0] {
		case "cat", "sha256sum", "journalctl":
			ok = true
		case "systemctl":
			ok = f[1] == "status"
		case "incus":
			ok = (f[1] == "project" && f[2] == "list") || (f[1] == "config" && f[2] == "trust" && f[3] == "list") || f[1] == "list"
		case "lxc-uictl":
			ok = f[1] == "status" || (f[1] == "tenant" && f[2] == "list")
		}
		if !ok {
			t.Errorf("the auditor may run %q, which is not read-only", line)
		}
	}
	for _, want := range []string{"You never change anything", "Do not run `lxc-uictl verify`"} {
		if !strings.Contains(body, want) {
			t.Errorf("auditor lacks %q", want)
		}
	}
}

// The files the installer and the units refer to exist under these names.
func TestDeployFilesAgreeWithEachOther(t *testing.T) {
	socket, service, tunnel := read(t, "deploy/lxc-ui.socket"), read(t, "deploy/lxc-ui.service"), read(t, "deploy/cloudflared-lxc-ui.service")
	for _, want := range []string{"ListenStream=/run/lxc-ui/http.sock", "SocketUser=lxcui", "SocketGroup=cloudflared", "SocketMode=0660"} {
		if !strings.Contains(socket, want) {
			t.Errorf("lxc-ui.socket lacks %s", want)
		}
	}
	if n := strings.Count(socket, "\nListen"); n != 1 {
		t.Errorf("lxc-ui.socket declares %d listeners", n)
	}
	for _, want := range []string{"User=lxcui", "Group=lxcui", "SupplementaryGroups=\n", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "RestrictAddressFamilies=AF_UNIX AF_INET\n",
		"ExecStart=/usr/local/bin/lxc-ui -config /etc/lxc-ui/config.json"} {
		if !strings.Contains(service, want) {
			t.Errorf("lxc-ui.service lacks %q", want)
		}
	}
	for _, banned := range []string{"AF_INET6", "AF_NETLINK", "AmbientCapabilities=CAP", "User=root", "ReadWritePaths"} {
		if strings.Contains(service, banned) {
			t.Errorf("lxc-ui.service contains %s", banned)
		}
	}
	for _, want := range []string{"User=cloudflared", "NoNewPrivileges=yes", "--config /etc/cloudflared/config.yml"} {
		if !strings.Contains(tunnel, want) {
			t.Errorf("cloudflared-lxc-ui.service lacks %s", want)
		}
	}
	fw := read(t, "deploy/firewall.nft.in")
	for _, want := range []string{"type filter hook input priority filter; policy drop;", "tcp dport { @SSH_PORTS@ } accept", "table inet lxc-ui\ndelete table inet lxc-ui\n"} {
		if !strings.Contains(fw, want) {
			t.Errorf("firewall.nft.in lacks %q", want)
		}
	}
	if strings.Contains(fw, "flush ruleset") {
		t.Error("the firewall file flushes other tables, the engine's included")
	}
	preseed := read(t, "deploy/incus-preseed.yaml")
	if !strings.Contains(preseed, "core.https_address: 127.0.0.1:8443") {
		t.Error("the preseed does not keep the API on loopback")
	}
}
