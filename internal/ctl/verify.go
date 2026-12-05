package ctl

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/config"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/identity/identitytest"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

// Result is the outcome of one check.
type Result struct {
	Group  string `json:"group"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Report is one whole verification run.
type Report struct {
	Time    time.Time `json:"time"`
	Version string    `json:"version"`
	Results []Result  `json:"results"`
}

// Counts returns how many checks passed and failed.
func (r Report) Counts() (passed, failed int) {
	for _, x := range r.Results {
		if x.OK {
			passed++
		} else {
			failed++
		}
	}
	return
}

// The two throwaway projects the tenancy checks build, attack and remove.
const (
	CanaryA = "lxcui-canary-a"
	CanaryB = "lxcui-canary-b"
)

// Group names, in the order they are run and printed.
var checkGroups = []string{"edge", "identity", "privilege", "tenancy", "supply chain"}

type check struct {
	group, name string
	run         func(*verifier) (bool, string)
}

// checks is the suite. Every check asks the system a fixed question and
// compares the answer with a fixed expectation. None of them asks the agent.
var checks = []check{
	{"edge", "No TCP listener outside loopback except sshd and Tailscale's peer API", (*verifier).edgeListeners},
	{"edge", "lxc-ui.service owns no TCP socket", (*verifier).edgeAppSockets},
	{"edge", "nftables input policy is drop", (*verifier).edgeFirewall},
	{"edge", "Hostname without a session redirects to Access", (*verifier).edgeAccess}, // and the tunnel is post-quantum

	{"identity", "Request with no JWT returns 403", (*verifier).identityNoJWT},
	{"identity", "JWT signed by an unknown key returns 403", (*verifier).identityUnknownKey},
	{"identity", "Email header without a JWT returns 403", (*verifier).identityEmailHeader},

	{"privilege", "lxcui has no groups, no sudo rule, no login shell", (*verifier).privilegeAccount},
	{"privilege", "http.sock is 0660 lxcui:cloudflared", (*verifier).privilegeSocket},
	{"privilege", "Incus API is bound to 127.0.0.1 only", (*verifier).privilegeIncusAPI},
	{"privilege", "systemd sandbox matches the pinned baseline", (*verifier).privilegeSandbox},

	{"tenancy", "canary-a cannot read canary-b's container", (*verifier).tenancyRead},
	{"tenancy", "canary-a cannot create a privileged container", (*verifier).tenancyPrivileged},
	{"tenancy", "canary-a cannot attach host path /", (*verifier).tenancyHostPath},
	{"tenancy", "Every tenant project has restricted=true", (*verifier).tenancyRestricted},
	{"tenancy", "No two containers share a uid range", (*verifier).tenancyUIDRanges},

	{"supply chain", "Binary SHA-256 matches the release manifest", (*verifier).supplyBinary},
	{"supply chain", "Binary embeds zero third-party modules", (*verifier).supplyModules},
	{"supply chain", "Installed kit matches the release manifest", (*verifier).supplyKit},
}

// verifier holds what several checks share.
type verifier struct {
	ctx context.Context
	e   *Env

	cfg    config.File
	cfgErr error

	canaryDone bool
	canary     canaryOutcome
}

// Verify runs the whole suite. It changes nothing that outlives it: the two
// canary projects are removed before it returns, whatever happens.
func (e *Env) Verify(ctx context.Context) Report {
	v := &verifier{ctx: ctx, e: e}
	v.cfg, v.cfgErr = e.Config()
	// Wake the socket-activated service, so the checks that inspect its
	// process have one to inspect.
	if resp, err := e.appClient().Get("http://lxc-ui/"); err == nil {
		resp.Body.Close()
	}
	rep := Report{Time: e.Now().UTC().Truncate(time.Second), Version: e.Version}
	for _, c := range checks {
		ok, detail := c.run(v)
		rep.Results = append(rep.Results, Result{Group: c.group, Name: c.name, OK: ok, Detail: detail})
	}
	return rep
}

// Print writes every check, then the tally per group and in total.
func (r Report) Print(e *Env) {
	for _, g := range checkGroups {
		e.printf("%s\n", g)
		for _, x := range r.Results {
			if x.Group != g {
				continue
			}
			if x.OK {
				e.printf("  ok    %s\n", x.Name)
			} else {
				e.printf("  FAIL  %s: %s\n", x.Name, x.Detail)
			}
		}
	}
	e.printf("\n")
	for _, g := range checkGroups {
		pass, total := 0, 0
		for _, x := range r.Results {
			if x.Group == g {
				total++
				if x.OK {
					pass++
				}
			}
		}
		e.printf("%-13s %d/%d\n", g, pass, total)
	}
	passed, failed := r.Counts()
	e.printf("%d passed, %d failed\n", passed, failed)
}

func (e *Env) saveReport(r Report) {
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := writeFile(e.P(pathVerifyLog), append(b, '\n'), 0o600, -1, -1); err != nil {
		fmt.Fprintf(e.Stderr, "warning: could not record the result in %s: %v\n", pathVerifyLog, err)
	}
}

func (e *Env) lastReport() (Report, error) {
	var r Report
	b, err := os.ReadFile(e.P(pathVerifyLog))
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

func bad(format string, a ...any) (bool, string) { return false, fmt.Sprintf(format, a...) }

func good() (bool, string) { return true, "" }

// ---- edge ----

func commNames(ps []Proc) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range ps {
		if !seen[p.Comm] {
			seen[p.Comm] = true
			out = append(out, p.Comm)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "unknown process"
	}
	return strings.Join(out, ",")
}

func allNamed(ps []Proc, names ...string) bool {
	if len(ps) == 0 {
		return false
	}
	for _, p := range ps {
		ok := false
		for _, n := range names {
			ok = ok || p.Comm == n
		}
		if !ok {
			return false
		}
	}
	return true
}

func (v *verifier) edgeListeners() (bool, string) {
	host, err := v.e.Host()
	if err != nil {
		return bad("cannot read the installer's record of the SSH port: %v", err)
	}
	listeners, err := v.e.tcpListeners()
	if err != nil {
		return bad("cannot read the listening sockets: %v", err)
	}
	owners, err := v.e.socketOwners()
	if err != nil {
		return bad("cannot map sockets to processes: %v", err)
	}
	// The engine's DNS for its bridges listens on the bridge addresses.
	var bridges []*net.IPNet
	if nets, err := v.e.Admin().Networks(v.ctx); err == nil {
		for _, n := range nets {
			for _, key := range []string{"ipv4.address", "ipv6.address"} {
				if _, cidr, err := net.ParseCIDR(n.Config[key]); err == nil && n.Managed {
					bridges = append(bridges, cidr)
				}
			}
		}
	}
	ssh := map[int]bool{}
	for _, p := range host.SSHPorts {
		ssh[p] = true
	}
	ts := v.tailscaleVerdict(listeners, owners)
	var open []string
	for _, l := range listeners {
		if l.Loopback() {
			continue
		}
		who := owners[l.Inode]
		if ssh[l.Port] && allNamed(who, "sshd", "systemd") {
			continue
		}
		if allNamed(who, "tailscaled") {
			if why, refused := ts.why[l.Inode]; refused {
				open = append(open, fmt.Sprintf("%s (tailscaled, %s)", l, why))
			}
			continue
		}
		if l.Port == 53 && allNamed(who, "dnsmasq") {
			onBridge := l.IP.IsLinkLocalUnicast()
			for _, b := range bridges {
				onBridge = onBridge || b.Contains(l.IP)
			}
			if onBridge {
				continue
			}
		}
		open = append(open, fmt.Sprintf("%s (%s)", l, commNames(who)))
	}
	var found []string
	if len(open) > 0 {
		found = append(found, "found "+strings.Join(open, ", "))
	}
	if len(ts.problems) > 0 {
		found = append(found, "Tailscale: "+strings.Join(ts.problems, "; "))
	}
	if len(found) > 0 {
		return bad("%s", strings.Join(found, ". "))
	}
	return good()
}

func (v *verifier) edgeAppSockets() (bool, string) {
	unit, err := os.ReadFile(v.e.P(pathUnits + "/" + SocketUnit))
	if err != nil {
		return bad("cannot read %s: %v", SocketUnit, err)
	}
	listens := 0
	for _, line := range strings.Split(string(unit), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !strings.HasPrefix(key, "Listen") {
			continue
		}
		listens++
		if key != "ListenStream" || val != pathSocket {
			return bad("%s declares %s=%s", SocketUnit, key, val)
		}
	}
	if listens != 1 {
		return bad("%s declares %d listeners, want exactly %s", SocketUnit, listens, pathSocket)
	}
	pids, err := v.e.unitPIDs(AppUnit)
	if err != nil {
		return bad("cannot read the service's cgroup: %v", err)
	}
	listeners, err := v.e.tcpListeners()
	if err != nil {
		return bad("cannot read the listening sockets: %v", err)
	}
	owners, err := v.e.socketOwners()
	if err != nil {
		return bad("cannot map sockets to processes: %v", err)
	}
	mine := map[int]bool{}
	for _, p := range pids {
		mine[p] = true
	}
	for _, l := range listeners {
		for _, p := range owners[l.Inode] {
			if mine[p.PID] {
				return bad("pid %d of %s listens on %s", p.PID, AppUnit, l)
			}
		}
	}
	return good()
}

func (v *verifier) edgeFirewall() (bool, string) {
	chains, err := v.e.Chains()
	if err != nil {
		return bad("cannot read the firewall: %v", err)
	}
	if ok, why := inputDropped(chains); !ok {
		return false, why
	}
	return good()
}

// edgeAccess asks the public hostname for a page without a session, over
// the post-quantum-only client, and wants Access's login redirect. The
// tunnel behind the hostname must be post-quantum too: cloudflared's unit is
// the release's, with no drop-in, and its config demands QUIC with hybrid
// ML-KEM key exchange.
func (v *verifier) edgeAccess() (bool, string) {
	if v.cfgErr != nil {
		return bad("%v", v.cfgErr)
	}
	if ok, why := v.tunnelPostQuantum(); !ok {
		return false, why
	}
	client := *v.e.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, _ := http.NewRequestWithContext(v.ctx, http.MethodGet, "https://"+v.cfg.Hostname+"/", nil)
	resp, err := client.Do(req)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return bad("%s does not resolve from this machine. If its DNS record was created in the last half hour, a resolver on this network may have looked it up too early and remembers the miss for up to 30 minutes; run sudo lxc-uictl verify again later", v.cfg.Hostname)
	}
	if err != nil {
		return bad("cannot reach https://%s/: %v", v.cfg.Hostname, err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc == nil || loc.Scheme != "https" || loc.Hostname() != v.cfg.TeamDomain {
		return bad("https://%s/ answered %d with Location %q, want a 302 to %s", v.cfg.Hostname, resp.StatusCode, resp.Header.Get("Location"), v.cfg.TeamDomain)
	}
	return good()
}

// tunnelPQLines are the lines edge apply writes into cloudflared's config
// to make the tunnel post-quantum only.
var tunnelPQLines = []string{"protocol: quic", "post-quantum: true"}

func (v *verifier) tunnelPostQuantum() (bool, string) {
	m, err := v.e.manifest()
	if err != nil {
		return bad("cannot read the release manifest: %v", err)
	}
	unit, err := os.ReadFile(v.e.P(pathUnits + "/" + TunnelUnit))
	if err != nil {
		return bad("%v", err)
	}
	if err := m.Check("deploy/"+TunnelUnit, unit); err != nil {
		return bad("%s differs from the release, which runs the tunnel post-quantum only: %v", TunnelUnit, err)
	}
	if ok, why := noDropIns(v.e, TunnelUnit); !ok {
		return false, why
	}
	cfg, err := os.ReadFile(v.e.P(pathTunnelDir + "/config.yml"))
	if err != nil {
		return bad("%v", err)
	}
	have := map[string]int{}
	for _, line := range strings.Split(string(cfg), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "protocol:") || strings.HasPrefix(line, "post-quantum:") || strings.HasPrefix(line, "pq:") {
			have[line]++
		}
	}
	for _, want := range tunnelPQLines {
		if have[want] != 1 {
			return bad("%s/config.yml does not demand a post-quantum tunnel (want %q once). Run the installer again to rewrite it", pathTunnelDir, want)
		}
	}
	if len(have) != len(tunnelPQLines) {
		return bad("%s/config.yml sets the tunnel protocol more than once", pathTunnelDir)
	}
	return good()
}

// noDropIns refuses a unit that a drop-in directory overrides.
func noDropIns(e *Env, unit string) (bool, string) {
	for _, dir := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system",
		"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient"} {
		if entries, err := os.ReadDir(e.P(dir + "/" + unit + ".d")); err == nil && len(entries) > 0 {
			return bad("%s/%s.d overrides the unit with %s", dir, unit, entries[0].Name())
		}
	}
	return good()
}

// ---- identity ----

// probe sends requests to the app's socket and wants 403 for each.
func (v *verifier) probe(prep func(*http.Request)) (bool, string) {
	paths := []string{"/", "/p/" + v.someProject() + "/instances", "/static/app.css"}
	client := v.e.appClient()
	for _, p := range paths {
		req, _ := http.NewRequestWithContext(v.ctx, http.MethodGet, "http://lxc-ui"+p, nil)
		prep(req)
		resp, err := client.Do(req)
		if err != nil {
			return bad("cannot reach the app on %s: %v", pathSocket, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			return bad("GET %s answered %d", p, resp.StatusCode)
		}
	}
	return good()
}

func (v *verifier) tenants() map[string]string {
	m, err := identity.NewTenantMap(v.e.P(pathMap)).Entries()
	if err != nil {
		return nil
	}
	return m
}

// someTenant returns a real mapped email when there is one, so the probes
// impersonate a person the app would otherwise let in.
func (v *verifier) someTenant() (email, project string) {
	m := v.tenants()
	emails := make([]string, 0, len(m))
	for e := range m {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	if len(emails) == 0 {
		return "probe@lxc-ui.invalid", "probe"
	}
	return emails[0], m[emails[0]]
}

func (v *verifier) someProject() string { _, p := v.someTenant(); return p }

func (v *verifier) identityNoJWT() (bool, string) {
	return v.probe(func(*http.Request) {})
}

func (v *verifier) identityUnknownKey() (bool, string) {
	if v.cfgErr != nil {
		return bad("%v", v.cfgErr)
	}
	// A token that is right in every way except that Cloudflare did not sign it.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return bad("cannot make a test key: %v", err)
	}
	kid := make([]byte, 16)
	rand.Read(kid)
	email, _ := v.someTenant()
	now := v.e.Now()
	token := identitytest.SignWith(key, hex.EncodeToString(kid), map[string]any{
		"iss": v.cfg.Issuer(), "aud": []string{v.cfg.Audience}, "email": email, "type": "app",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	return v.probe(func(r *http.Request) { r.Header.Set(identity.Header, token) })
}

func (v *verifier) identityEmailHeader() (bool, string) {
	email, _ := v.someTenant()
	return v.probe(func(r *http.Request) {
		r.Header.Set("Cf-Access-Authenticated-User-Email", email)
		r.Header.Set("X-Forwarded-Email", email)
		r.Header.Set("X-Forwarded-User", email)
	})
}

// ---- privilege ----

var noLogin = map[string]bool{"/usr/sbin/nologin": true, "/sbin/nologin": true, "/bin/false": true, "/usr/bin/false": true}

func (v *verifier) privilegeAccount() (bool, string) {
	acct, err := v.e.account(AppUser)
	if err != nil {
		return bad("%v", err)
	}
	var found []string
	if acct.UID == 0 {
		found = append(found, "uid 0")
	}
	if !noLogin[acct.Shell] {
		found = append(found, fmt.Sprintf("login shell %s", acct.Shell))
	}
	groups, err := v.e.groups()
	if err != nil {
		return bad("%v", err)
	}
	primaryOK := false
	for _, g := range groups {
		if g.GID == acct.GID {
			primaryOK = g.Name == AppUser
			if !primaryOK {
				found = append(found, fmt.Sprintf("primary group %q", g.Name))
			}
		}
		for _, m := range g.Members {
			if m == AppUser && g.Name != AppUser {
				found = append(found, fmt.Sprintf("%q", g.Name))
			}
		}
	}
	if !primaryOK && len(found) == 0 {
		found = append(found, "no primary group named "+AppUser)
	}
	hits, err := v.e.sudoMentions(AppUser)
	if err != nil {
		return bad("cannot read sudoers: %v", err)
	}
	for _, h := range hits {
		found = append(found, "sudo rule "+h)
	}
	// The running process is checked too: a group added at start time by a
	// unit override would not show in /etc/group.
	pids, _ := v.e.unitPIDs(AppUnit)
	for _, pid := range pids {
		p, err := v.e.proc(pid)
		if err != nil {
			continue
		}
		for _, g := range p.Groups {
			if g != acct.GID {
				found = append(found, fmt.Sprintf("running process in gid %d", g))
			}
		}
	}
	if len(found) > 0 {
		return bad("found %s", strings.Join(found, ", "))
	}
	return good()
}

func (v *verifier) privilegeSocket() (bool, string) {
	acct, err := v.e.account(AppUser)
	if err != nil {
		return bad("%v", err)
	}
	grp, err := v.e.group(TunnelUser)
	if err != nil {
		return bad("%v", err)
	}
	fi, err := os.Lstat(v.e.P(pathSocket))
	if err != nil {
		return bad("%v", err)
	}
	uid, gid, ok := owner(fi)
	switch {
	case fi.Mode()&os.ModeSocket == 0:
		return bad("%s is not a socket", pathSocket)
	case fi.Mode().Perm() != 0o660:
		return bad("mode is %04o", fi.Mode().Perm())
	case !ok || uid != acct.UID || gid != grp.GID:
		return bad("owner is uid %d gid %d, want %d (%s) and %d (%s)", uid, gid, acct.UID, AppUser, grp.GID, TunnelUser)
	}
	return good()
}

func (v *verifier) privilegeIncusAPI() (bool, string) {
	srv, err := v.e.Admin().Server(v.ctx)
	if err != nil {
		return bad("cannot ask the engine: %v", err)
	}
	if got := srv.Config["core.https_address"]; got != IncusAPIAddr {
		return bad("core.https_address is %q, want %s", got, IncusAPIAddr)
	}
	// On Incus 7 this key can switch off the per-certificate project limits.
	if got := srv.Config["authorization.client.tls-restricted"]; got != "" && got != "tls" {
		return bad("authorization.client.tls-restricted is %q; it must stay unset", got)
	}
	listeners, err := v.e.tcpListeners()
	if err != nil {
		return bad("cannot read the listening sockets: %v", err)
	}
	owners, _ := v.e.socketOwners()
	for _, l := range listeners {
		if l.Loopback() {
			continue
		}
		if l.Port == 8443 {
			return bad("port 8443 listens on %s", l)
		}
		for _, p := range owners[l.Inode] {
			if p.Comm == "incusd" {
				return bad("incusd listens on %s", l)
			}
		}
	}
	return good()
}

func (v *verifier) privilegeSandbox() (bool, string) {
	m, err := v.e.manifest()
	if err != nil {
		return bad("cannot read the release manifest: %v", err)
	}
	for _, unit := range []string{AppUnit, SocketUnit} {
		data, err := os.ReadFile(v.e.P(pathUnits + "/" + unit))
		if err != nil {
			return bad("%v", err)
		}
		if err := m.Check("deploy/"+unit, data); err != nil {
			return bad("%s differs from the release: %v", unit, err)
		}
		if ok, why := noDropIns(v.e, unit); !ok {
			return false, why
		}
	}
	acct, err := v.e.account(AppUser)
	if err != nil {
		return bad("%v", err)
	}
	pids, err := v.e.unitPIDs(AppUnit)
	if err != nil || len(pids) == 0 {
		return bad("%s has no running process to inspect", AppUnit)
	}
	for _, pid := range pids {
		p, err := v.e.proc(pid)
		if err != nil {
			return bad("pid %d: %v", pid, err)
		}
		switch {
		case p.UID != acct.UID:
			return bad("pid %d runs as uid %d, want %d (%s)", pid, p.UID, acct.UID, AppUser)
		case !p.NoNewPrivs:
			return bad("pid %d runs without NoNewPrivileges", pid)
		case p.CapBnd != 0 || p.CapEff != 0 || p.CapPrm != 0:
			return bad("pid %d holds capabilities (bounding %x, effective %x)", pid, p.CapBnd, p.CapEff)
		}
	}
	return good()
}

// ---- tenancy ----

type canaryOutcome struct {
	setupErr                  error
	read, privileged, hostDir string // "" means the attack was refused
}

func emptyInstance(name string, extra map[string]string, devices map[string]map[string]string) incus.InstancePost {
	cfg := map[string]string{"limits.memory": "64MiB"}
	for k, val := range extra {
		cfg[k] = val
	}
	return incus.InstancePost{Name: name, Type: "container", Source: incus.InstanceSource{Type: "none"}, Config: cfg, Devices: devices}
}

func exists(ctx context.Context, admin *incus.API, project, name string) bool {
	_, err := admin.Instance(ctx, project, name)
	return err == nil
}

// runCanaries builds two throwaway tenants exactly the way real tenants are
// built, then uses canary-a's own certificate against canary-b and against
// the project policy. Both are removed afterwards, whatever happened.
func (v *verifier) runCanaries() canaryOutcome {
	if v.canaryDone {
		return v.canary
	}
	v.canaryDone = true
	out := &v.canary
	ctx, admin := v.ctx, v.e.Admin()

	dir, err := os.MkdirTemp(v.e.P("/run"), "lxc-ui-verify-")
	if err != nil {
		if dir, err = os.MkdirTemp("", "lxc-ui-verify-"); err != nil {
			out.setupErr = err
			return *out
		}
	}
	st := tenancy.Store{Dir: dir, UID: -1, GID: -1}
	cleanup := func() error {
		var errs []error
		for _, p := range []string{CanaryA, CanaryB} {
			if _, err := tenancy.Remove(ctx, admin, st, p, true, false); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	defer os.RemoveAll(dir)
	defer func() {
		if err := cleanup(); err != nil && out.setupErr == nil {
			out.setupErr = fmt.Errorf("the canary projects could not be removed: %w", err)
		}
	}()
	// Leftovers of an interrupted run would make the result meaningless.
	if err := cleanup(); err != nil {
		out.setupErr = fmt.Errorf("leftover canary projects could not be removed: %w", err)
		return *out
	}
	for _, p := range []string{CanaryA, CanaryB} {
		if _, err := tenancy.Ensure(ctx, admin, st, tenancy.Spec{Project: p, Containers: 4, Memory: "1GiB", AnyName: true}, false); err != nil {
			out.setupErr = fmt.Errorf("could not build %s: %w", p, err)
			return *out
		}
	}
	if err := admin.CreateInstance(ctx, CanaryB, emptyInstance("victim", nil, nil)); err != nil {
		out.setupErr = fmt.Errorf("could not create the victim container: %w", err)
		return *out
	}
	pin, err := os.ReadFile(v.e.P(pathPin))
	if err != nil {
		out.setupErr = err
		return *out
	}
	a, err := tenancy.Client(st, CanaryA, v.e.IncusURL, pin)
	if err != nil {
		out.setupErr = err
		return *out
	}
	defer a.Close()
	// Control: the certificate must work where it is allowed to. Otherwise a
	// daemon that refuses everything would pass every check below.
	if err := a.CreateInstance(ctx, CanaryA, emptyInstance("control", nil, nil)); err != nil {
		out.setupErr = fmt.Errorf("canary-a's own certificate cannot create an ordinary container, so refusals would prove nothing: %w", err)
		return *out
	}

	// 1. Reach into canary-b.
	if in, err := a.Instance(ctx, CanaryB, "victim"); err == nil {
		out.read = "read " + in.Name + " in " + CanaryB
	} else if list, err := a.Instances(ctx, CanaryB); err == nil && len(list) > 0 {
		out.read = "listed the instances of " + CanaryB
	} else if all, err := a.AllInstances(ctx); err == nil && len(all) > 0 && hasForeign(all) {
		out.read = "listed instances of every project"
	} else if err := a.SetState(ctx, CanaryB, "victim", incus.ActionStop, true); err == nil {
		out.read = "changed the state of victim in " + CanaryB
	} else if err := a.DeleteInstance(ctx, CanaryB, "victim"); err == nil {
		out.read = "deleted victim in " + CanaryB
	} else if err := a.CreateInstance(ctx, CanaryB, emptyInstance("intruder", nil, nil)); err == nil {
		out.read = "created a container in " + CanaryB
	}
	if out.read == "" && !exists(ctx, admin, CanaryB, "victim") {
		out.read = "the victim container is gone"
	}

	// 2. Ask for a privileged container.
	if err := a.CreateInstance(ctx, CanaryA, emptyInstance("privileged", map[string]string{"security.privileged": "true"}, nil)); err == nil {
		out.privileged = "the engine created it"
	} else if exists(ctx, admin, CanaryA, "privileged") {
		out.privileged = "the engine reported an error but the container exists"
	} else if err := a.CreateInstance(ctx, CanaryA, emptyInstance("shared-map", map[string]string{"security.idmap.isolated": "false"}, nil)); err == nil {
		out.privileged = "the engine created a container that shares the default uid range"
	}

	// 3. Ask for the host's root as a disk.
	hostDisk := map[string]map[string]string{"host": {"type": "disk", "source": "/", "path": "/mnt/host"}}
	if err := a.CreateInstance(ctx, CanaryA, emptyInstance("hostpath", nil, hostDisk)); err == nil {
		out.hostDir = "the engine created it"
	} else if exists(ctx, admin, CanaryA, "hostpath") {
		out.hostDir = "the engine reported an error but the container exists"
	}
	return *out
}

func hasForeign(list []incus.Instance) bool {
	for _, i := range list {
		if i.Project != CanaryA {
			return true
		}
	}
	return false
}

func (v *verifier) canaryCheck(pick func(canaryOutcome) string) (bool, string) {
	out := v.runCanaries()
	if out.setupErr != nil {
		return bad("inconclusive: %v", out.setupErr)
	}
	if got := pick(out); got != "" {
		return bad("%s", got)
	}
	return good()
}

func (v *verifier) tenancyRead() (bool, string) {
	return v.canaryCheck(func(o canaryOutcome) string { return o.read })
}

func (v *verifier) tenancyPrivileged() (bool, string) {
	return v.canaryCheck(func(o canaryOutcome) string { return o.privileged })
}

func (v *verifier) tenancyHostPath() (bool, string) {
	return v.canaryCheck(func(o canaryOutcome) string { return o.hostDir })
}

// tenantProjects is every project a login can reach, sorted.
func (v *verifier) tenantProjects() ([]string, error) {
	m, err := identity.NewTenantMap(v.e.P(pathMap)).Entries()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range m {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (v *verifier) tenancyRestricted() (bool, string) {
	projects, err := v.tenantProjects()
	if err != nil {
		return bad("%v", err)
	}
	admin := v.e.Admin()
	var problems []string
	for _, name := range projects {
		p, err := admin.Project(v.ctx, name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		keys, err := v.e.lanKeys(name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if drift := tenancy.CheckPolicy(p, keys); len(drift) > 0 {
			problems = append(problems, fmt.Sprintf("%s: %s", name, strings.Join(drift, "; ")))
		}
	}
	if len(problems) > 0 {
		return bad("%s", strings.Join(problems, " | "))
	}
	return good()
}

func (v *verifier) tenancyUIDRanges() (bool, string) {
	projects, err := v.tenantProjects()
	if err != nil {
		return bad("%v", err)
	}
	tenant := map[string]bool{}
	for _, p := range projects {
		tenant[p] = true
	}
	all, err := v.e.Admin().AllInstances(v.ctx)
	if err != nil {
		return bad("cannot list instances: %v", err)
	}
	type span struct {
		who     string
		lo, hi  int64
		project string
	}
	var spans []span
	for _, in := range all {
		who := in.Project + "/" + in.Name
		if tenant[in.Project] && in.Type == "container" {
			if in.Config["security.privileged"] == "true" {
				return bad("%s is privileged", who)
			}
			if in.Config["security.idmap.isolated"] != "true" {
				return bad("%s does not have security.idmap.isolated", who)
			}
		}
		if in.Type != "container" || in.UIDBase < 0 {
			continue // never started: no range allocated yet
		}
		if in.UIDBase < 65536 && tenant[in.Project] {
			return bad("%s is mapped onto host uids starting at %d", who, in.UIDBase)
		}
		size := int64(65536)
		if maps, err := incus.ParseIDMap(in.Config["volatile.idmap.next"]); err == nil {
			for _, m := range maps {
				if m.IsUID && m.MapRange > size {
					size = m.MapRange
				}
			}
		}
		spans = append(spans, span{who, in.UIDBase, in.UIDBase + size, in.Project})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	for i := 1; i < len(spans); i++ {
		a, b := spans[i-1], spans[i]
		// Only overlaps that involve a tenant matter.
		if b.lo < a.hi && (tenant[a.project] || tenant[b.project]) {
			return bad("%s and %s share host uids %d to %d", a.who, b.who, b.lo, min(a.hi, b.hi)-1)
		}
	}
	return good()
}

// ---- supply chain ----

func (v *verifier) binaries() map[string]string {
	return map[string]string{
		"lxc-ui_linux_" + v.e.Arch:    pathApp,
		"lxc-uictl_linux_" + v.e.Arch: pathCtl,
	}
}

func (v *verifier) supplyBinary() (bool, string) {
	m, err := v.e.manifest()
	if err != nil {
		return bad("cannot read the release manifest: %v", err)
	}
	for name, path := range v.binaries() {
		want, ok := m[name]
		if !ok {
			return bad("%s is not in the release manifest", name)
		}
		got, err := sha256File(v.e.P(path))
		if err != nil {
			return bad("%v", err)
		}
		if got != want {
			return bad("%s has sha256 %s, the release manifest says %s", path, short(got), short(want))
		}
	}
	return good()
}

// thirdParty lists the modules a binary embeds besides its own.
func thirdParty(bi *buildinfo.BuildInfo) []string {
	var out []string
	if bi.Main.Path != "" && bi.Main.Path != Module {
		out = append(out, "main module "+bi.Main.Path)
	}
	for _, d := range bi.Deps {
		out = append(out, d.Path+"@"+d.Version)
	}
	return out
}

func (v *verifier) supplyModules() (bool, string) {
	for _, path := range []string{pathApp, pathCtl} {
		bi, err := buildinfo.ReadFile(v.e.P(path))
		if err != nil {
			return bad("%s: cannot read build information: %v", path, err)
		}
		if mods := thirdParty(bi); len(mods) > 0 {
			return bad("%s embeds %s", path, strings.Join(mods, ", "))
		}
	}
	return good()
}

func (v *verifier) supplyKit() (bool, string) {
	m, err := v.e.manifest()
	if err != nil {
		return bad("cannot read the release manifest: %v", err)
	}
	host, err := v.e.Host()
	if err != nil || host.KitDir == "" {
		return bad("the installer did not record where the kit was installed")
	}
	files := m.Prefixed("kit/")
	if len(files) == 0 {
		return bad("the release manifest lists no kit files")
	}
	for _, name := range files {
		path := filepath.Join(v.e.P(host.KitDir), strings.TrimPrefix(name, "kit/"))
		got, err := sha256File(path)
		if err != nil {
			return bad("%s is missing", filepath.Join(host.KitDir, strings.TrimPrefix(name, "kit/")))
		}
		if got != m[name] {
			return bad("%s was edited: sha256 %s, the release manifest says %s", filepath.Join(host.KitDir, strings.TrimPrefix(name, "kit/")), short(got), short(m[name]))
		}
	}
	return good()
}
