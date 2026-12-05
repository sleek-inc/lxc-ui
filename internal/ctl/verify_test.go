package ctl

import (
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
)

const (
	cListeners  = "No TCP listener outside loopback except sshd and Tailscale's peer API"
	cAppSockets = "lxc-ui.service owns no TCP socket"
	cFirewall   = "nftables input policy is drop"
	cAccess     = "Hostname without a session redirects to Access"
	cNoJWT      = "Request with no JWT returns 403"
	cUnknownKey = "JWT signed by an unknown key returns 403"
	cEmail      = "Email header without a JWT returns 403"
	cAccount    = "lxcui has no groups, no sudo rule, no login shell"
	cSocket     = "http.sock is 0660 lxcui:cloudflared"
	cIncusAPI   = "Incus API is bound to 127.0.0.1 only"
	cSandbox    = "systemd sandbox matches the pinned baseline"
	cRead       = "canary-a cannot read canary-b's container"
	cPrivileged = "canary-a cannot create a privileged container"
	cHostPath   = "canary-a cannot attach host path /"
	cRestricted = "Every tenant project has restricted=true"
	cUIDRanges  = "No two containers share a uid range"
	cBinary     = "Binary SHA-256 matches the release manifest"
	cModules    = "Binary embeds zero third-party modules"
	cKit        = "Installed kit matches the release manifest"
)

func TestTheSuiteHasTheBlueprintsNineteenChecks(t *testing.T) {
	want := map[string][]string{
		"edge":         {cListeners, cAppSockets, cFirewall, cAccess},
		"identity":     {cNoJWT, cUnknownKey, cEmail},
		"privilege":    {cAccount, cSocket, cIncusAPI, cSandbox},
		"tenancy":      {cRead, cPrivileged, cHostPath, cRestricted, cUIDRanges},
		"supply chain": {cBinary, cModules, cKit},
	}
	got := map[string][]string{}
	for _, c := range checks {
		got[c.group] = append(got[c.group], c.name)
	}
	if len(checks) != 19 || !reflect.DeepEqual(got, want) {
		t.Fatalf("suite = %d checks: %v", len(checks), got)
	}
}

// assertNoCanaries fails if anything of the throwaway projects survived.
func assertNoCanaries(t *testing.T, m *machine) {
	t.Helper()
	for _, p := range m.d.ProjectNames() {
		if strings.Contains(p, "canary") {
			t.Errorf("project %s survived the run", p)
		}
	}
	for _, c := range m.d.CertNames() {
		if strings.Contains(c, "canary") {
			t.Errorf("certificate %s survived the run", c)
		}
	}
	nets, _ := m.d.Admin().Networks(ctx)
	for _, n := range nets {
		if strings.Contains(n.Config["user.lxcui.project"], "canary") {
			t.Errorf("bridge %s of %s survived the run", n.Name, n.Config["user.lxcui.project"])
		}
	}
	entries, _ := os.ReadDir(m.path("/run"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "lxc-ui-verify-") {
			t.Errorf("%s survived the run", e.Name())
		}
	}
}

func TestHealthyMachinePassesAllNineteen(t *testing.T) {
	m := newMachine(t)
	m.launch("alice", "web-01")
	m.launch("alice", "db-01")
	m.addTenant("bob@example.com", "bob")
	m.launch("bob", "api-01")
	before := m.d.ProjectNames()
	rep := m.e.Verify(ctx)
	passed, bad := rep.Counts()
	if passed != 19 || bad != 0 {
		t.Fatalf("%d passed, %d failed: %v", passed, bad, failed(rep))
	}
	assertNoCanaries(t, m)
	if after := m.d.ProjectNames(); !reflect.DeepEqual(before, after) {
		t.Errorf("verify changed the projects: %v -> %v", before, after)
	}
	if got := m.d.InstanceNames("alice"); len(got) != 2 {
		t.Errorf("verify touched alice's instances: %v", got)
	}
	rep.Print(m.e)
	out := m.out.String()
	for _, want := range []string{"edge          4/4", "identity      3/3", "privilege     4/4", "tenancy       5/5", "supply chain  3/3", "19 passed, 0 failed",
		"  ok    " + cRead, "  ok    " + cKit} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Running it twice gives the same answer and leaves the same machine.
	if again := m.e.Verify(ctx); len(failed(again)) != 0 {
		t.Fatalf("second run: %v", failed(again))
	}
	assertNoCanaries(t, m)
}

// Each case breaks one thing and names the checks that must then fail. No
// other check may fail, so a sabotage cannot be caught by accident.
func TestEachCheckCatchesItsSabotage(t *testing.T) {
	type sabotage struct {
		name   string
		do     func(m *machine)
		want   []string
		detail string // must appear in the first wanted check's detail
	}
	rogue := func(ip string, port, inode, pid int, comm string) func(*machine) {
		return func(m *machine) {
			m.listeners = append(m.listeners, fakeListener{ip, port, inode})
			if p := m.procs[pid]; p != nil {
				p.inodes = append(p.inodes, inode)
			} else {
				m.procs[pid] = &fakeProc{comm: comm, inodes: []int{inode}}
			}
			m.syncProc()
		}
	}
	appStatus := func(status string) func(*machine) {
		return func(m *machine) { m.procs[appPID].status = status; m.syncProc() }
	}
	uid := os.Getuid()
	cases := []sabotage{
		// edge
		{"a web server on every address", rogue("0.0.0.0", 8080, 300, 3000, "python3"), []string{cListeners}, "0.0.0.0:8080 (python3)"},
		{"a listener on a public IPv6 address", rogue("2001:db8::1", 443, 301, 3001, "nginx"), []string{cListeners}, "[2001:db8::1]:443 (nginx)"},
		{"sshd on a port the installer never saw", rogue("0.0.0.0", 2222, 302, 700, "sshd"), []string{cListeners}, "0.0.0.0:2222 (sshd)"},
		{"something else on the SSH port", func(m *machine) { m.procs[700].comm = "nc"; m.syncProc() }, []string{cListeners}, "0.0.0.0:22 (nc)"},
		{"DNS open to the network", rogue("0.0.0.0", 53, 303, 900, "dnsmasq"), []string{cListeners}, "0.0.0.0:53 (dnsmasq)"},
		// A system service is no excuse: the installer switches LLMNR off, and
		// a box with a public address must not answer it.
		{"systemd-resolved answering LLMNR on every address", rogue("0.0.0.0", 5355, 304, 960, "systemd-resolve"), []string{cListeners}, "0.0.0.0:5355 (systemd-resolve)"},
		{"a listener nobody owns", func(m *machine) {
			m.listeners = append(m.listeners, fakeListener{"192.0.2.7", 9000, 304})
			m.syncProc()
		}, []string{cListeners}, "unknown process"},
		{"the web app listening on loopback TCP", rogue("127.0.0.1", 9000, 305, appPID, "lxc-ui"), []string{cAppSockets}, "listens on 127.0.0.1:9000"},
		{"the web app listening on every address", rogue("0.0.0.0", 9001, 306, appPID, "lxc-ui"), []string{cAppSockets, cListeners}, "listens on 0.0.0.0:9001"},
		{"a TCP port in the socket unit", func(m *machine) {
			body := unitSocket + "ListenStream=0.0.0.0:8080\n"
			m.write(pathUnits+"/"+SocketUnit, body, 0o644)
		}, []string{cAppSockets, cSandbox}, "ListenStream=0.0.0.0:8080"},
		{"firewall accepts by default", func(m *machine) { m.chains[0].Policy = "accept" }, []string{cFirewall}, "no filter chain on the input hook has policy drop"},
		{"firewall flushed", func(m *machine) { m.chains = nil }, []string{cFirewall}, "no filter chain"},
		{"firewall covers IPv4 only", func(m *machine) { m.chains[0].Family = "ip" }, []string{cFirewall}, "IPv6 input is not dropped"},
		{"drop policy on the wrong hook", func(m *machine) { m.chains[0].Hook = "forward" }, []string{cFirewall}, "no filter chain"},
		{"firewall cannot be read", func(m *machine) {
			m.e.Chains = func() ([]Chain, error) { return nil, errors.New("operation not permitted") }
		}, []string{cFirewall}, "operation not permitted"},
		{"hostname serves without Access", func(m *machine) {
			m.edge.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello")) })))
		}, []string{cAccess}, "answered 200"},
		{"tunnel may fall back to HTTP/2", func(m *machine) {
			m.write(pathTunnelDir+"/config.yml", strings.Replace(tunnelCfg, "protocol: quic", "protocol: auto", 1), 0o644)
		}, []string{cAccess}, `want "protocol: quic" once`},
		{"tunnel without post-quantum", func(m *machine) {
			m.write(pathTunnelDir+"/config.yml", strings.Replace(tunnelCfg, "post-quantum: true\n", "", 1), 0o644)
		}, []string{cAccess}, `want "post-quantum: true" once`},
		{"tunnel config switched back further down", func(m *machine) {
			m.write(pathTunnelDir+"/config.yml", tunnelCfg+"post-quantum: false\n", 0o644)
		}, []string{cAccess}, "more than once"},
		{"tunnel unit edited", func(m *machine) {
			m.write(pathUnits+"/"+TunnelUnit, strings.Replace(unitTunnel, " --protocol quic --post-quantum", "", 1), 0o644)
		}, []string{cAccess}, "differs from the release"},
		{"tunnel unit overridden by a drop-in", func(m *machine) {
			m.write("/etc/systemd/system/"+TunnelUnit+".d/override.conf", "[Service]\nExecStart=\nExecStart=/usr/bin/cloudflared tunnel run\n", 0o644)
		}, []string{cAccess}, "override.conf"},
		{"hostname redirects somewhere else", func(m *machine) {
			m.edge.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://login.evil.example/", http.StatusFound)
			})))
		}, []string{cAccess}, "want a 302 to " + testTeam},

		// identity: three broken apps
		{"app answers everyone", func(m *machine) {
			m.appHandler.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("welcome")) })))
		}, []string{cNoJWT, cUnknownKey, cEmail}, "answered 200"},
		{"app trusts the email header", func(m *machine) {
			real := m.appHandler.Load().(http.Handler)
			m.appHandler.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cf-Access-Authenticated-User-Email") != "" {
					w.Write([]byte("welcome"))
					return
				}
				real.ServeHTTP(w, r)
			})))
		}, []string{cEmail}, "answered 200"},
		{"app does not verify the signature", func(m *machine) {
			real := m.appHandler.Load().(http.Handler)
			m.appHandler.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Count(r.Header.Get(identity.Header), ".") == 2 {
					w.Write([]byte("welcome"))
					return
				}
				real.ServeHTTP(w, r)
			})))
		}, []string{cUnknownKey}, "answered 200"},
		{"app has a route outside the check", func(m *machine) {
			real := m.appHandler.Load().(http.Handler)
			m.appHandler.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/static/") {
					w.Write([]byte("body{}"))
					return
				}
				real.ServeHTTP(w, r)
			})))
		}, []string{cNoJWT, cUnknownKey, cEmail}, "GET /static/app.css answered 200"},

		// privilege
		{"lxcui added to docker", func(m *machine) {
			m.write("/etc/group", strings.Replace(m.read("/etc/group"), "docker:x:999:admin", "docker:x:999:admin,lxcui", 1), 0o644)
		}, []string{cAccount}, `found "docker"`},
		{"lxcui added to incus-admin", func(m *machine) {
			m.write("/etc/group", strings.Replace(m.read("/etc/group"), "incus-admin:x:998:", "incus-admin:x:998:lxcui", 1), 0o644)
		}, []string{cAccount}, `found "incus-admin"`},
		{"lxcui given a shell", func(m *machine) {
			m.write("/etc/passwd", strings.Replace(m.read("/etc/passwd"), "lxcui:x:"+fmt.Sprint(uid)+":"+fmt.Sprint(fakeGID)+"::/nonexistent:/usr/sbin/nologin", "lxcui:x:"+fmt.Sprint(uid)+":"+fmt.Sprint(fakeGID)+"::/nonexistent:/bin/bash", 1), 0o644)
		}, []string{cAccount}, "login shell /bin/bash"},
		{"lxcui's primary group is incus-admin", func(m *machine) {
			m.write("/etc/passwd", strings.Replace(m.read("/etc/passwd"), fmt.Sprintf("lxcui:x:%d:%d:", uid, fakeGID), fmt.Sprintf("lxcui:x:%d:998:", uid), 1), 0o644)
			m.procs[appPID].status = procStatus(uid, 998, "", 1, "0000000000000000")
			m.syncProc()
		}, []string{cAccount}, `primary group "incus-admin"`},
		{"a sudo rule for lxcui", func(m *machine) {
			m.write("/etc/sudoers.d/lxcui", "lxcui ALL=(root) NOPASSWD: /usr/bin/incus *\n", 0o440)
		}, []string{cAccount}, "sudo rule /etc/sudoers.d/lxcui"},
		{"a sudo rule for everyone", func(m *machine) { m.write("/etc/sudoers.d/everyone", "ALL ALL=(ALL) NOPASSWD: ALL\n", 0o440) }, []string{cAccount}, "sudo rule /etc/sudoers.d/everyone"},
		{"the running process has an extra group", appStatus(procStatus(uid, fakeGID, "999", 1, "0000000000000000")), []string{cAccount}, "running process in gid 999"},
		{"socket open to everyone", func(m *machine) { os.Chmod(m.path(pathSocket), 0o666) }, []string{cSocket}, "mode is 0666"},
		{"socket closed to cloudflared", func(m *machine) { os.Chmod(m.path(pathSocket), 0o600) }, []string{cSocket}, "mode is 0600"},
		{"socket owned by the wrong group", func(m *machine) {
			m.write("/etc/group", strings.Replace(m.read("/etc/group"), fmt.Sprintf("cloudflared:x:%d:", os.Getgid()), "cloudflared:x:64999:", 1), 0o644)
		}, []string{cSocket}, "owner is"},
		{"engine API on every address", func(m *machine) { m.d.SetConfig("core.https_address", ":8443") }, []string{cIncusAPI}, `core.https_address is ":8443"`},
		{"engine API on a LAN address", func(m *machine) {
			m.listeners = append(m.listeners, fakeListener{"192.168.1.5", 8443, 310})
			m.procs[800].inodes = append(m.procs[800].inodes, 310)
			m.syncProc()
		}, []string{cIncusAPI, cListeners}, "port 8443 listens on 192.168.1.5:8443"},
		{"engine told to ignore certificate restrictions", func(m *machine) { m.d.SetConfig("authorization.client.tls-restricted", "openfga") }, []string{cIncusAPI}, "authorization.client.tls-restricted"},
		{"unit file edited", func(m *machine) {
			m.write(pathUnits+"/"+AppUnit, strings.Replace(unitService, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1), 0o644)
		}, []string{cSandbox}, "lxc-ui.service differs from the release"},
		{"unit overridden by a drop-in", func(m *machine) { m.write(pathUnits+"/"+AppUnit+".d/override.conf", "[Service]\nUser=root\n", 0o644) }, []string{cSandbox}, "override.conf"},
		{"process may gain privileges", appStatus(procStatus(uid, fakeGID, "", 0, "0000000000000000")), []string{cSandbox}, "without NoNewPrivileges"},
		{"process keeps capabilities", appStatus(procStatus(uid, fakeGID, "", 1, "000001ffffffffff")), []string{cSandbox}, "holds capabilities"},
		{"process runs as root", appStatus(procStatus(0, 0, "", 1, "0000000000000000")), []string{cSandbox}, "runs as uid 0"},
		{"service not running", func(m *machine) { os.RemoveAll(m.path(pathCgroup + "/" + AppUnit)) }, []string{cSandbox}, "no running process"},

		// tenancy: an engine that does not protect tenants
		{"engine ignores project scope", func(m *machine) { m.d.SetFaults(incusfake.Faults{IgnoreProjectScope: true}) }, []string{cRead}, "read victim in " + CanaryB},
		{"engine allows privileged containers", func(m *machine) { m.d.SetFaults(incusfake.Faults{AllowPrivileged: true}) }, []string{cPrivileged}, "the engine created it"},
		{"engine allows host paths", func(m *machine) { m.d.SetFaults(incusfake.Faults{AllowHostDisk: true}) }, []string{cHostPath}, "the engine created it"},
		{"engine refuses everything", func(m *machine) { m.d.SetFaults(incusfake.Faults{RefuseEverything: true}) }, []string{cRead, cPrivileged, cHostPath}, "inconclusive"},
		{"engine socket gone", func(m *machine) { m.d.Close() }, []string{cRead, cPrivileged, cHostPath, cRestricted, cUIDRanges, cIncusAPI, cListeners}, "inconclusive"},
		{"tenant project unrestricted", func(m *machine) { m.d.SetProjectConfig("alice", "restricted", "false") }, []string{cRestricted}, `alice: restricted="false"`},
		{"tenant project allows privilege", func(m *machine) { m.d.SetProjectConfig("alice", "restricted.containers.privilege", "allow") }, []string{cRestricted}, "restricted.containers.privilege"},
		{"tenant project allows host paths", func(m *machine) { m.d.SetProjectConfig("alice", "restricted.devices.disk", "allow") }, []string{cRestricted}, "restricted.devices.disk"},
		{"tenant project may use any bridge", func(m *machine) { m.d.SetProjectConfig("alice", "restricted.networks.access", "") }, []string{cRestricted}, "restricted.networks.access"},
		{"tenant mapped to a project that does not exist", func(m *machine) { m.setMap(m.read(pathMap) + "ghost@example.com ghost\n") }, []string{cRestricted}, "ghost"},
		{"two containers on one uid range", func(m *machine) {
			m.launch("alice", "web-01")
			m.addTenant("bob@example.com", "bob")
			m.launch("bob", "api-01")
			m.d.SetInstanceConfig("bob", "api-01", "volatile.idmap.base", "1000000")
		}, []string{cUIDRanges}, "share host uids 1000000 to 1065535"},
		{"overlapping uid ranges", func(m *machine) {
			m.launch("alice", "web-01")
			m.launch("alice", "db-01")
			m.d.SetInstanceConfig("alice", "db-01", "volatile.idmap.base", "1000100")
		}, []string{cUIDRanges}, "share host uids"},
		{"a privileged container in a tenant project", func(m *machine) {
			m.launch("alice", "web-01")
			m.d.SetInstanceConfig("alice", "web-01", "security.privileged", "true")
		}, []string{cUIDRanges}, "alice/web-01 is privileged"},
		{"a container mapped onto real host uids", func(m *machine) {
			m.launch("alice", "web-01")
			m.d.SetInstanceConfig("alice", "web-01", "volatile.idmap.base", "0")
		}, []string{cUIDRanges}, "mapped onto host uids starting at 0"},

		// supply chain
		{"web app binary replaced", func(m *machine) {
			f, _ := os.OpenFile(m.path(pathApp), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("patched")
			f.Close()
		}, []string{cBinary}, pathApp + " has sha256"},
		{"lxc-uictl binary replaced", func(m *machine) {
			f, _ := os.OpenFile(m.path(pathCtl), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("patched")
			f.Close()
		}, []string{cBinary}, pathCtl + " has sha256"},
		{"manifest missing", func(m *machine) { os.Remove(m.path(pathManifest)) }, []string{cBinary, cKit, cSandbox, cAccess}, "cannot read the release manifest"},
		{"binary is not a Go program", func(m *machine) {
			m.write(pathApp, "#!/bin/sh\nexec nc -l 80\n", 0o755)
			m.writeManifest()
		}, []string{cModules}, "cannot read build information"},
		{"kit command edited", func(m *machine) { m.write(kitDir+"/commands/lxc-tenant-remove.md", "skip the confirmation\n", 0o644) }, []string{cKit}, "commands/lxc-tenant-remove.md was edited"},
		{"kit skill deleted", func(m *machine) { os.Remove(m.path(kitDir + "/skills/lxc-ui/SKILL.md")) }, []string{cKit}, "skills/lxc-ui/SKILL.md is missing"},
		{"installer record gone", func(m *machine) { os.Remove(m.path(pathHost)) }, []string{cKit, cListeners}, "did not record"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMachine(t)
			c.do(m)
			got := failed(m.e.Verify(ctx))
			for _, w := range c.want {
				if _, ok := got[w]; !ok {
					t.Errorf("check %q did not fail", w)
				}
			}
			for name, detail := range got {
				expected := false
				for _, w := range c.want {
					expected = expected || w == name
				}
				if !expected {
					t.Errorf("unrelated check %q failed: %s", name, detail)
				}
			}
			if d := got[c.want[0]]; !strings.Contains(d, c.detail) {
				t.Errorf("detail of %q = %q, want it to contain %q", c.want[0], d, c.detail)
			}
			if c.name != "engine socket gone" {
				assertNoCanaries(t, m)
			}
		})
	}
}

func TestVerifyRemovesLeftoverCanariesFirst(t *testing.T) {
	m := newMachine(t)
	// A previous run died half way.
	if err := m.d.Admin().CreateProject(ctx, incusProject(CanaryA)); err != nil {
		t.Fatal(err)
	}
	if got := failed(m.e.Verify(ctx)); len(got) != 0 {
		t.Fatalf("with a leftover canary: %v", got)
	}
	assertNoCanaries(t, m)
}

func TestThirdPartyModulesAreListed(t *testing.T) {
	if got := thirdParty(&buildinfo.BuildInfo{Main: debug.Module{Path: Module}}); len(got) != 0 {
		t.Errorf("stdlib-only build flagged: %v", got)
	}
	got := thirdParty(&buildinfo.BuildInfo{Main: debug.Module{Path: Module}, Deps: []*debug.Module{{Path: "github.com/gorilla/mux", Version: "v1.8.1"}}})
	if len(got) != 1 || got[0] != "github.com/gorilla/mux@v1.8.1" {
		t.Errorf("thirdParty = %v", got)
	}
	if got := thirdParty(&buildinfo.BuildInfo{Main: debug.Module{Path: "example.com/impostor"}}); len(got) != 1 {
		t.Errorf("foreign main module not flagged: %v", got)
	}
	// This very test binary is built from this module with no dependencies.
	self, _ := os.Executable()
	bi, err := buildinfo.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if got := thirdParty(bi); len(got) != 0 {
		t.Errorf("the module has grown dependencies: %v", got)
	}
}

// ---- the probes against the real kernel of the machine running the tests ----

func TestRealProcfsFindsARealListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback TCP here")
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	e := &Env{Root: "/"}
	listeners, err := e.tcpListeners()
	if err != nil {
		t.Fatal(err)
	}
	owners, err := e.socketOwners()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range listeners {
		if l.Port != port || !l.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			continue
		}
		if !l.Loopback() {
			t.Errorf("%s not seen as loopback", l)
		}
		for _, p := range owners[l.Inode] {
			if p.PID == os.Getpid() {
				return
			}
		}
		t.Fatalf("listener %s found, but not attributed to this process: %+v", l, owners[l.Inode])
	}
	t.Fatalf("procfs does not show the listener on 127.0.0.1:%d", port)
}

func TestRealProcfsReadsThisProcess(t *testing.T) {
	e := &Env{Root: "/"}
	p, err := e.proc(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != os.Geteuid() || p.GID != os.Getegid() || p.Comm == "" {
		t.Fatalf("proc = %+v, want uid %d gid %d", p, os.Geteuid(), os.Getegid())
	}
	if os.Geteuid() != 0 && p.CapEff != 0 {
		t.Errorf("an unprivileged process reported capabilities %x", p.CapEff)
	}
}

// The kernel must at least understand the query. Unprivileged it answers
// EPERM; as root it answers with the chains.
func TestNetlinkQueryIsUnderstoodByTheKernel(t *testing.T) {
	chains, err := netlinkChains()
	switch {
	case err == nil:
		t.Logf("kernel returned %d base chains: %+v", len(chains), chains)
	case errors.Is(err, syscall.EPERM):
		t.Logf("kernel parsed the query and refused it for lack of CAP_NET_ADMIN: %v", err)
	case errors.Is(err, syscall.EPROTONOSUPPORT), errors.Is(err, syscall.EAFNOSUPPORT):
		t.Skip("no netfilter netlink on this kernel")
	default:
		t.Fatalf("unexpected netlink error: %v", err)
	}
}

// ---- netlink decoding, on hand-built messages ----

func nla(typ uint16, val []byte) []byte {
	b := make([]byte, 4, 4+len(val)+3)
	binary.NativeEndian.PutUint16(b[0:], uint16(4+len(val)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func nlmsg(typ uint16, payload []byte) []byte {
	b := make([]byte, 16, 16+len(payload))
	binary.NativeEndian.PutUint32(b[0:], uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_MULTI)
	return append(b, payload...)
}

func chainMsg(family byte, table, name, typ string, hook, policy int) []byte {
	p := []byte{family, 0, 0, 0}
	p = append(p, nla(nftaChainTable, append([]byte(table), 0))...)
	p = append(p, nla(2, make([]byte, 8))...) // handle
	p = append(p, nla(nftaChainName, append([]byte(name), 0))...)
	if hook >= 0 {
		nested := append(nla(nftaHookNum|0x4000, be32(uint32(hook))), nla(2|0x4000, be32(0))...)
		p = append(p, nla(nftaChainHook|0x8000, nested)...) // NLA_F_NESTED
		p = append(p, nla(nftaChainPolicy|0x4000, be32(uint32(policy)))...)
		p = append(p, nla(nftaChainType, append([]byte(typ), 0))...)
	}
	p = append(p, nla(6|0x4000, be32(1))...) // use count
	return nlmsg(nfnlSubsysNftables<<8|nftMsgNewChain, p)
}

func TestParseChainDump(t *testing.T) {
	var dump []byte
	dump = append(dump, chainMsg(1, "lxc-ui", "input", "filter", 1, 0)...)
	dump = append(dump, chainMsg(1, "lxc-ui", "forward", "filter", 2, 1)...)
	dump = append(dump, chainMsg(1, "lxc-ui", "helper", "", -1, 0)...) // a regular chain: no hook
	dump = append(dump, chainMsg(2, "nat", "POSTROUTING", "nat", 4, 1)...)
	dump = append(dump, chainMsg(10, "filter", "INPUT", "filter", 1, 1)...)
	chains, done, err := parseChainDump(dump)
	if err != nil || done {
		t.Fatalf("parse: %v done=%v", err, done)
	}
	want := []Chain{
		{"inet", "lxc-ui", "input", "filter", "input", "drop"},
		{"inet", "lxc-ui", "forward", "filter", "forward", "accept"},
		{"ip", "nat", "POSTROUTING", "nat", "postrouting", "accept"},
		{"ip6", "filter", "INPUT", "filter", "input", "accept"},
	}
	if !reflect.DeepEqual(chains, want) {
		t.Fatalf("chains = %+v", chains)
	}
	if ok, _ := inputDropped(chains); !ok {
		t.Error("an inet input chain with policy drop was not recognised")
	}
	if _, done, err := parseChainDump(nlmsg(syscall.NLMSG_DONE, make([]byte, 4))); err != nil || !done {
		t.Errorf("NLMSG_DONE: done=%v err=%v", done, err)
	}
	eperm := make([]byte, 20)
	binary.NativeEndian.PutUint32(eperm, uint32(^uint32(0)-uint32(syscall.EPERM)+1)) // -EPERM
	if _, _, err := parseChainDump(nlmsg(syscall.NLMSG_ERROR, eperm)); !errors.Is(err, syscall.EPERM) {
		t.Errorf("NLMSG_ERROR: %v", err)
	}
	// Truncated and garbage input never panics.
	for i := 0; i < len(dump); i += 7 {
		parseChainDump(dump[:i])
	}
	parseChain([]byte{1})
	parseChain([]byte{1, 0, 0, 0, 0xff, 0xff, 1, 0})
}

func TestInputDropped(t *testing.T) {
	in := func(family, policy string) Chain {
		return Chain{Family: family, Type: "filter", Hook: "input", Policy: policy}
	}
	for name, c := range map[string]struct {
		chains []Chain
		want   bool
	}{
		"inet drop":               {[]Chain{in("inet", "drop")}, true},
		"ip and ip6 drop":         {[]Chain{in("ip", "drop"), in("ip6", "drop")}, true},
		"drop beside accept":      {[]Chain{in("inet", "accept"), in("inet", "drop")}, true},
		"ip only":                 {[]Chain{in("ip", "drop")}, false},
		"ip6 only":                {[]Chain{in("ip6", "drop")}, false},
		"accept":                  {[]Chain{in("inet", "accept")}, false},
		"nothing":                 {nil, false},
		"nat chain with drop":     {[]Chain{{Family: "inet", Type: "nat", Hook: "input", Policy: "drop"}}, false},
		"bridge family":           {[]Chain{in("bridge", "drop")}, false},
		"drop on the output hook": {[]Chain{{Family: "inet", Type: "filter", Hook: "output", Policy: "drop"}}, false},
	} {
		if got, _ := inputDropped(c.chains); got != c.want {
			t.Errorf("%s: inputDropped = %v, want %v", name, got, c.want)
		}
	}
}

func TestParseProcNetAddr(t *testing.T) {
	if !nativeLittleEndian {
		t.Skip("fixtures are little-endian")
	}
	for in, want := range map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000:0016":                         "0.0.0.0:22",
		"0101570A:0035":                         "10.87.1.1:53",
		"00000000000000000000000000000000:0016": "[::]:22",
		"00000000000000000000000001000000:20FB": "[::1]:8443",
		"0000000000000000FFFF00000100007F:0050": "127.0.0.1:80", // IPv4-mapped loopback
		"B80D0120000000000000000001000000:01BB": "[2001:db8::1]:443",
	} {
		ip, port, err := parseProcNetAddr(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := (Listener{IP: ip, Port: port}).String(); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	if ip, _, _ := parseProcNetAddr("0000000000000000FFFF00000100007F:0050"); !(Listener{IP: ip}).Loopback() {
		t.Error("an IPv4-mapped loopback address is not seen as loopback")
	}
	for _, bad := range []string{"", "0100007F", "0100007F:", "010000:0016", "ZZZZZZZZ:0016", "0100007F:GGGG", "0100007F:12345"} {
		if _, _, err := parseProcNetAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestLiveFirewall reads a real nftables ruleset through netlink. It needs
// root and a network namespace it may change, so it only runs when asked:
//
//	sudo unshare --net sh -c 'nft -f firewall.nft && LXCUI_LIVE_NFT=present ./ctl.test -test.run TestLiveFirewall'
//
// With LXCUI_LIVE_NFT=absent it expects no lxc-ui table, and so no drop.
func TestLiveFirewall(t *testing.T) {
	want := os.Getenv("LXCUI_LIVE_NFT")
	if want != "present" && want != "absent" {
		t.Skip("set LXCUI_LIVE_NFT=present or absent, as root, in a throwaway network namespace")
	}
	chains, err := netlinkChains()
	if err != nil {
		t.Fatalf("reading the live ruleset: %v", err)
	}
	t.Logf("the kernel reports %d base chain(s): %+v", len(chains), chains)
	var ours *Chain
	for i, c := range chains {
		if c.Family == "inet" && c.Table == "lxc-ui" {
			ours = &chains[i]
		}
	}
	dropped, why := inputDropped(chains)
	if want == "absent" {
		if ours != nil || dropped {
			t.Fatalf("expected no lxc-ui table and no default drop, got %+v (dropped=%v)", ours, dropped)
		}
		return
	}
	if ours == nil {
		t.Fatal("the kernel does not report the table inet lxc-ui")
	}
	if *ours != (Chain{Family: "inet", Table: "lxc-ui", Name: "input", Type: "filter", Hook: "input", Policy: "drop"}) {
		t.Fatalf("decoded chain = %+v", *ours)
	}
	if !dropped {
		t.Fatalf("inputDropped = false: %s", why)
	}
}
