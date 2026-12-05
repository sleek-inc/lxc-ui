package ctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/config"
	"github.com/sleek-inc/lxc-ui/internal/csrf"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/identity/identitytest"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
	"github.com/sleek-inc/lxc-ui/internal/web"
)

const (
	appPID     = 4242
	fakeGID    = 4242 // lxcui's primary group on the fabricated machine
	testHost   = "lxc.example.com"
	testTeam   = "team.cloudflareaccess.com"
	testAud    = "aud-of-the-test-application"
	kitDir     = "/home/admin/.claude"
	testTag    = "v0.1.0"
	testArch   = "amd64"
	aliceEmail = "alice@example.com"
)

var ctx = context.Background()

// machine is a whole lxc-ui host fabricated under a temporary root: procfs,
// cgroupfs, /etc, unit files, a release manifest, the fake engine on its
// unix socket and the real web app on its unix socket.
type machine struct {
	t      *testing.T
	e      *Env
	root   string
	d      *incusfake.Daemon
	out    *bytes.Buffer
	chains []Chain
	signer *identitytest.Signer
	st     tenancy.Store

	appHandler swap // served on http.sock
	edge       swap // stands in for Cloudflare's edge
	signals    []string
	now        time.Time

	listeners []fakeListener
	procs     map[int]*fakeProc
}

// swap is a handler that tests can replace while a server is running.
type swap struct {
	mu sync.Mutex
	h  http.Handler
}

func (s *swap) Store(h http.Handler) { s.mu.Lock(); s.h = h; s.mu.Unlock() }

func (s *swap) Load() http.Handler { s.mu.Lock(); defer s.mu.Unlock(); return s.h }

type fakeListener struct {
	ip    string
	port  int
	inode int
}

type fakeProc struct {
	comm   string
	inodes []int
	status string
}

func (m *machine) path(abs string) string { return filepath.Join(m.root, abs) }

func (m *machine) write(abs, body string, mode os.FileMode) {
	m.t.Helper()
	p := m.path(abs)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) read(abs string) string {
	m.t.Helper()
	b, err := os.ReadFile(m.path(abs))
	if err != nil {
		m.t.Fatal(err)
	}
	return string(b)
}

func sum(body string) string {
	s := sha256.Sum256([]byte(body))
	return hex.EncodeToString(s[:])
}

func procStatus(uid, gid int, groups string, nnp int, capBnd string) string {
	return fmt.Sprintf("Name:\tlxc-ui\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\nNoNewPrivs:\t%d\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t%s\nSeccomp:\t2\n",
		uid, uid, uid, uid, gid, gid, gid, gid, groups, nnp, capBnd)
}

func procNetAddr(ip string, port int) string {
	p := net.ParseIP(ip)
	raw := p.To4()
	if raw == nil {
		raw = p.To16()
	}
	out := make([]byte, len(raw))
	for w := 0; w < len(raw); w += 4 {
		if nativeLittleEndian {
			out[w], out[w+1], out[w+2], out[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
		} else {
			copy(out[w:w+4], raw[w:w+4])
		}
	}
	return strings.ToUpper(hex.EncodeToString(out)) + ":" + fmt.Sprintf("%04X", port)
}

// syncProc rewrites the fabricated /proc from m.listeners and m.procs.
func (m *machine) syncProc() {
	m.t.Helper()
	os.RemoveAll(m.path("/proc"))
	v4 := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	v6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for i, l := range m.listeners {
		if strings.Contains(l.ip, ":") {
			v6 += fmt.Sprintf("%4d: %s 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", i, procNetAddr(l.ip, l.port), l.inode)
		} else {
			v4 += fmt.Sprintf("%4d: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", i, procNetAddr(l.ip, l.port), l.inode)
		}
	}
	// An established connection must never be mistaken for a listener.
	v4 += fmt.Sprintf("%4d: %s %s 01 00000000:00000000 00:00000000 00000000     0        0 999 1 0000000000000000 100 0 0 10 0\n", 99, procNetAddr("192.0.2.10", 44321), procNetAddr("192.0.2.1", 443))
	m.write("/proc/net/tcp", v4, 0o444)
	m.write("/proc/net/tcp6", v6, 0o444)
	for pid, p := range m.procs {
		dir := fmt.Sprintf("/proc/%d", pid)
		m.write(dir+"/comm", p.comm+"\n", 0o444)
		st := p.status
		if st == "" {
			st = fmt.Sprintf("Name:\t%s\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nNoNewPrivs:\t0\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n", p.comm)
		}
		m.write(dir+"/status", st, 0o444)
		os.MkdirAll(m.path(dir+"/fd"), 0o755)
		os.Symlink("/dev/null", m.path(dir+"/fd/0"))
		for i, ino := range p.inodes {
			if err := os.Symlink(fmt.Sprintf("socket:[%d]", ino), m.path(fmt.Sprintf("%s/fd/%d", dir, i+3))); err != nil {
				m.t.Fatal(err)
			}
		}
	}
	os.MkdirAll(m.path("/proc/self"), 0o755) // non-numeric entries are skipped
}

var kitFiles = map[string]string{
	"kit/skills/lxc-ui/SKILL.md":        "# lxc-ui skill\n",
	"kit/commands/lxc-status.md":        "status\n",
	"kit/commands/lxc-verify.md":        "verify\n",
	"kit/commands/lxc-tenant-add.md":    "tenant add\n",
	"kit/commands/lxc-tenant-remove.md": "tenant remove\n",
	"kit/commands/lxc-upgrade.md":       "upgrade\n",
	"kit/agents/lxc-ui-auditor.md":      "auditor\n",
}

const (
	unitTunnel  = "[Service]\nExecStart=/usr/bin/cloudflared tunnel --config /etc/cloudflared/config.yml --protocol quic --post-quantum run\n"
	tunnelCfg   = "tunnel: x\nno-autoupdate: true\nprotocol: quic\npost-quantum: true\ningress:\n  - service: http_status:404\n"
	unitService = "[Service]\nUser=lxcui\nNoNewPrivileges=yes\n"
	unitSocket  = "[Socket]\nListenStream=/run/lxc-ui/http.sock\nSocketMode=0660\nSocketUser=lxcui\nSocketGroup=cloudflared\n"
)

// writeManifest writes SHA256SUMS for the files as they are right now.
func (m *machine) writeManifest() {
	m.t.Helper()
	entries := map[string]string{
		"deploy/" + AppUnit:    sum(unitService),
		"deploy/" + SocketUnit: sum(unitSocket),
		"deploy/" + TunnelUnit: sum(unitTunnel),
	}
	for name, body := range kitFiles {
		entries[name] = sum(body)
	}
	for name, path := range map[string]string{"lxc-ui_linux_" + testArch: pathApp, "lxc-uictl_linux_" + testArch: pathCtl} {
		s, err := sha256File(m.path(path))
		if err != nil {
			m.t.Fatal(err)
		}
		entries[name] = s
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", entries[n], n)
	}
	m.write(pathManifest, b.String(), 0o644)
}

func copyFile(t *testing.T, src, dst string, mode os.FileMode) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(dst), 0o755)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	out.Close()
}

// newMachine fabricates a healthy machine with one tenant, alice.
func newMachine(t *testing.T) *machine {
	t.Helper()
	// Unix socket paths are short, so the root is too.
	root, err := os.MkdirTemp("", "lxm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	m := &machine{t: t, root: root, out: &bytes.Buffer{}, signer: identitytest.New(), now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	for _, d := range []string{"/etc/lxc-ui", "/etc/sudoers.d", "/var/lib/incus", "/var/lib/lxc-ui/tenants", "/var/log/lxc-ui", "/run/lxc-ui",
		"/usr/local/bin", "/usr/local/sbin", pathShare, pathCgroup + "/" + AppUnit, pathUnits, pathTunnelDir, kitDir} {
		if err := os.MkdirAll(m.path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	uid, gid := os.Getuid(), os.Getgid()
	m.write("/etc/passwd", fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\nlxcui:x:%d:%d::/nonexistent:/usr/sbin/nologin\ncloudflared:x:%d:%d::/nonexistent:/usr/sbin/nologin\n", uid, fakeGID, uid+1, gid), 0o644)
	m.write("/etc/group", fmt.Sprintf("root:x:0:\nsudo:x:27:admin\ndocker:x:999:admin\nincus-admin:x:998:\nlxcui:x:%d:\ncloudflared:x:%d:\n", fakeGID, gid), 0o644)
	m.write("/etc/gshadow", "root:*::\nsudo:*::admin\ndocker:!::admin\nincus-admin:!::\nlxcui:!::\ncloudflared:!::\n", 0o640)
	m.write("/etc/sudoers", "# sudoers\nDefaults\tenv_reset\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440)

	m.listeners = []fakeListener{{"0.0.0.0", 22, 100}, {"::", 22, 104}, {"127.0.0.1", 8443, 101}, {"10.87.1.1", 53, 102}, {"127.0.0.1", 20241, 103}, {"127.0.0.53", 53, 105}}
	m.procs = map[int]*fakeProc{
		1:      {comm: "systemd"},
		700:    {comm: "sshd", inodes: []int{100, 104}},
		800:    {comm: "incusd", inodes: []int{101}},
		900:    {comm: "dnsmasq", inodes: []int{102}},
		950:    {comm: "cloudflared", inodes: []int{103}},
		960:    {comm: "systemd-resolve", inodes: []int{105}},
		appPID: {comm: "lxc-ui", inodes: []int{200}, status: procStatus(uid, fakeGID, "", 1, "0000000000000000")},
	}
	m.syncProc()
	m.write(pathCgroup+"/"+AppUnit+"/cgroup.procs", fmt.Sprintf("%d\n", appPID), 0o644)

	// The engine.
	m.d, err = incusfake.Start(m.path("/var/lib/incus"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.d.Close)
	m.write(pathPin, string(m.d.ServerCertPEM), 0o644)
	m.st = tenancy.Store{Dir: m.path(pathTenants), UID: -1, GID: -1}

	cfg := config.Defaults()
	cfg.Hostname, cfg.TeamDomain, cfg.Audience = testHost, testTeam, testAud
	m.write(pathConfig, string(cfg.Marshal()), 0o640)
	m.write(pathHost, fmt.Sprintf(`{"ssh_ports":[22],"kit_dir":%q,"admin":"admin"}`+"\n", kitDir), 0o644)
	m.write(pathMap, "", 0o640)
	m.write(pathRelease, testTag+"\n", 0o644)

	// Release files.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, self, m.path(pathApp), 0o755)
	copyFile(t, self, m.path(pathCtl), 0o755)
	m.write(pathUnits+"/"+AppUnit, unitService, 0o644)
	m.write(pathUnits+"/"+SocketUnit, unitSocket, 0o644)
	m.write(pathUnits+"/"+TunnelUnit, unitTunnel, 0o644)
	m.write(pathTunnelDir+"/config.yml", tunnelCfg, 0o644)
	for name, body := range kitFiles {
		rel := strings.TrimPrefix(name, "kit/")
		m.write(kitDir+"/"+rel, body, 0o644)
		m.write(pathKitSource+"/"+rel, body, 0o644)
	}
	m.writeManifest()

	// Cloudflare's edge, as seen from outside: no session, so a redirect.
	m.edge.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+testTeam+"/cdn-cgi/access/login/"+testHost+"?kid="+testAud, http.StatusFound)
	})))
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.edge.Load().(http.Handler).ServeHTTP(w, r)
	}))
	t.Cleanup(edge.Close)
	edgeAddr := edge.Listener.Addr().String()

	m.e = &Env{
		Root: root, Version: testTag, Stdout: m.out, Stderr: m.out, Euid: 0, Arch: testArch,
		Now: func() time.Time { return m.now }, Getenv: func(string) string { return "" },
		HTTP: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the test edge has a throwaway certificate
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, edgeAddr)
			}}},
		Chains: func() ([]Chain, error) { return m.chains, nil },
		Signal: func(pid int, sig syscall.Signal) error {
			m.signals = append(m.signals, fmt.Sprintf("%d:%d", pid, sig))
			// SIGTERM stops the fabricated service: its cgroup empties, as
			// it does when the real process exits.
			if pid == appPID && sig == syscall.SIGTERM {
				os.WriteFile(m.path(pathCgroup+"/"+AppUnit+"/cgroup.procs"), nil, 0o644)
			}
			return nil
		},
		IncusURL: m.d.URL,
	}
	m.chains = []Chain{
		{Family: "inet", Table: "lxc-ui", Name: "input", Type: "filter", Hook: "input", Policy: "drop"},
		{Family: "inet", Table: "incus", Name: "in.incusbr0", Type: "filter", Hook: "input", Policy: "accept"},
		{Family: "inet", Table: "incus", Name: "fwd.incusbr0", Type: "filter", Hook: "forward", Policy: "accept"},
	}

	// The real web app on the real kind of socket.
	verifier, err := identity.NewVerifier(identity.Config{Issuer: cfg.Issuer(), Audience: cfg.Audience, Keys: m.signer.Keys(),
		Tenants: identity.NewTenantMap(m.path(pathMap))})
	if err != nil {
		t.Fatal(err)
	}
	protector, _ := csrf.NewRandom()
	mem, _ := cfg.Memory()
	app, err := web.New(web.Config{Hostname: testHost, Images: cfg.Images, MemoryOptions: mem, Verifier: verifier,
		Incus: &incus.CertConnector{BaseURL: m.d.URL, ServerCert: m.path(pathPin), Dir: m.st.Dir},
		Audit: audit.Open(m.path("/var/log/lxc-ui/audit.log"), nil), CSRF: protector, Log: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	m.appHandler.Store(http.Handler(app))
	ln, err := net.Listen("unix", m.path(pathSocket))
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(m.path(pathSocket), 0o660)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Socket activation: a connection starts the stopped service.
		procs := m.path(pathCgroup + "/" + AppUnit + "/cgroup.procs")
		if b, err := os.ReadFile(procs); err == nil && len(b) == 0 {
			os.WriteFile(procs, []byte(fmt.Sprintf("%d\n", appPID)), 0o644)
		}
		m.appHandler.Load().(http.Handler).ServeHTTP(w, r)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	m.addTenant(aliceEmail, "alice")
	return m
}

// addTenant provisions a tenant directly, without going through the CLI.
func (m *machine) addTenant(email, project string) {
	m.t.Helper()
	if _, err := tenancy.Ensure(ctx, m.d.Admin(), m.st, tenancy.Spec{Project: project}, false); err != nil {
		m.t.Fatal(err)
	}
	m.setMap(m.read(pathMap) + email + " " + project + "\n")
}

func (m *machine) setMap(body string) {
	m.t.Helper()
	tmp := m.path(pathMap) + ".tmp"
	os.WriteFile(tmp, []byte(body), 0o640)
	stamp := time.Now().Add(time.Duration(len(body)) * time.Second)
	os.Chtimes(tmp, stamp, stamp)
	if err := os.Rename(tmp, m.path(pathMap)); err != nil {
		m.t.Fatal(err)
	}
}

// launch starts a container in a tenant project with that tenant's own
// certificate.
func (m *machine) launch(project, name string) {
	m.t.Helper()
	api, err := tenancy.Client(m.st, project, m.d.URL, m.d.ServerCertPEM)
	if err != nil {
		m.t.Fatal(err)
	}
	if err := api.InProject(project).Launch(ctx, name, "debian/13", 256<<20, "test", incus.NIC{}); err != nil {
		m.t.Fatal(err)
	}
}

// run executes one lxc-uictl command line and returns its exit code and
// everything it printed.
func (m *machine) run(args ...string) (int, string) {
	m.out.Reset()
	code := m.e.Main(ctx, args)
	return code, m.out.String()
}

// appStatus asks the web app on its socket, signed in as email.
func (m *machine) appStatus(email, path string) int {
	m.t.Helper()
	req, _ := http.NewRequest("GET", "http://lxc-ui"+path, nil)
	req.Header.Set(identity.Header, m.signer.Token(email))
	resp, err := m.e.appClient().Do(req)
	if err != nil {
		m.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// failed returns the names of the checks that failed, with their details.
func failed(r Report) map[string]string {
	out := map[string]string{}
	for _, x := range r.Results {
		if !x.OK {
			out[x.Name] = x.Detail
		}
	}
	return out
}
