package ctl

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/config"
)

const (
	cfToken   = "cf-secret-token-0123456789abcdefghij"
	cfAccount = "acc0123456789abcdef0123456789abcd"
	cfZoneID  = "zone0123456789abcdef0123456789abc"
	cfAud     = "4f1c9a7e2b3d4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"
	cfTunnel  = "6ff42ae2-765d-4adf-8112-31c55c1551ef"
)

// fakeCloudflare implements the handful of v4 endpoints lxc-uictl calls,
// with the request and response shapes the API documentation gives.
type fakeCloudflare struct {
	mu          sync.Mutex
	calls       []string
	tokenStatus string
	// accountToken makes the token an account-owned one: refused by the
	// user endpoint, verified by the account's.
	accountToken bool
	orgMissing   bool
	tunnels      []map[string]string
	policies     []map[string]any
	apps         []map[string]any
	records      []map[string]any
	secrets      []string
}

func (f *fakeCloudflare) handler(t *testing.T) http.Handler {
	ok := func(w http.ResponseWriter, result any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
	}
	fail := func(w http.ResponseWriter, code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": msg}}, "result": nil})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+cfToken {
			fail(w, 403, "Invalid API Token")
			return
		}
		var body map[string]any
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
		}
		acct := "/accounts/" + cfAccount
		switch r.Method + " " + r.URL.Path {
		case "GET /user/tokens/verify":
			if f.accountToken {
				fail(w, 401, "Invalid API Token")
				return
			}
			ok(w, map[string]string{"id": "tok", "status": f.tokenStatus})
		case "GET " + acct + "/tokens/verify":
			if !f.accountToken {
				fail(w, 401, "Invalid API Token")
				return
			}
			ok(w, map[string]string{"id": "tok", "status": f.tokenStatus})
		case "GET /zones":
			if r.URL.Query().Get("name") == "example.com" {
				ok(w, []map[string]any{{"id": cfZoneID, "name": "example.com", "account": map[string]string{"id": cfAccount}}})
			} else {
				ok(w, []any{})
			}
		case "GET " + acct + "/access/organizations":
			if f.orgMissing {
				fail(w, 404, "access.api.error.not_found")
				return
			}
			ok(w, map[string]string{"auth_domain": testTeam, "name": "team"})
		case "GET " + acct + "/cfd_tunnel":
			out := []map[string]string{}
			for _, tn := range f.tunnels {
				if tn["name"] == r.URL.Query().Get("name") {
					out = append(out, tn)
				}
			}
			ok(w, out)
		case "POST " + acct + "/cfd_tunnel":
			secret, _ := body["tunnel_secret"].(string)
			raw, err := base64.StdEncoding.DecodeString(secret)
			if err != nil || len(raw) < 32 || body["config_src"] != "local" || body["name"] == "" {
				fail(w, 400, "bad tunnel request")
				return
			}
			f.secrets = append(f.secrets, secret)
			tn := map[string]string{"id": cfTunnel, "name": body["name"].(string)}
			f.tunnels = append(f.tunnels, tn)
			ok(w, tn)
		case "GET " + acct + "/access/policies":
			ok(w, f.policies)
		case "POST " + acct + "/access/policies":
			inc, _ := body["include"].([]any)
			if body["decision"] != "allow" || len(inc) != 1 {
				fail(w, 400, "bad policy")
				return
			}
			body["id"] = "pol-1"
			f.policies = append(f.policies, body)
			w.WriteHeader(201)
			ok(w, body)
		case "GET " + acct + "/access/apps":
			ok(w, f.apps)
		case "POST " + acct + "/access/apps":
			pols, _ := body["policies"].([]any)
			if body["type"] != "self_hosted" || body["domain"] == "" || len(pols) != 1 {
				fail(w, 400, "bad application")
				return
			}
			body["id"], body["aud"] = "app-1", cfAud
			f.apps = append(f.apps, body)
			w.WriteHeader(201)
			ok(w, body)
		case "GET /zones/" + cfZoneID + "/dns_records":
			ok(w, f.records)
		case "POST /zones/" + cfZoneID + "/dns_records":
			if body["type"] != "CNAME" || body["proxied"] != true {
				fail(w, 400, "bad record")
				return
			}
			body["id"] = "rec-1"
			f.records = append(f.records, body)
			ok(w, body)
		default:
			fail(w, 404, "no such route in the fake: "+r.Method+" "+r.URL.Path)
		}
	})
}

func (f *fakeCloudflare) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeCloudflare) index(call string) int {
	for i, c := range f.calls {
		if c == call {
			return i
		}
	}
	return -1
}

func newEdge(t *testing.T) (*machine, *fakeCloudflare) {
	m := newMachine(t)
	f := &fakeCloudflare{tokenStatus: "active"}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	m.e.CloudflareAPI = srv.URL
	m.e.HTTP = srv.Client()
	m.e.Getenv = func(k string) string {
		if k == "CLOUDFLARE_API_TOKEN" {
			return cfToken
		}
		return ""
	}
	os.Remove(m.path(pathConfig)) // as on a machine that is being installed
	return m, f
}

func TestEdgeApplyCreatesEverythingInOrder(t *testing.T) {
	m, f := newEdge(t)
	code, out := m.run("edge", "apply", "--hostname", testHost, "--email", "Admin@Example.com")
	if code != 0 {
		t.Fatalf("edge apply: %d\n%s", code, out)
	}
	wantOut(t, out, "token active; zone example.com; team "+testTeam, "tunnel lxc-ui-"+testHost+" created",
		`Access policy "lxc-ui `+testHost+`" created, allowing admin@example.com`, "Access application for "+testHost+" created",
		"DNS record "+testHost+" -> "+cfTunnel+".cfargotunnel.com", "todo          revoke the Cloudflare API token now")

	acct := "/accounts/" + cfAccount
	tunnel, policy, app, dns := f.index("POST "+acct+"/cfd_tunnel"), f.index("POST "+acct+"/access/policies"), f.index("POST "+acct+"/access/apps"), f.index("POST /zones/"+cfZoneID+"/dns_records")
	if !(tunnel >= 0 && tunnel < policy && policy < app && app < dns) {
		t.Errorf("order of creation is wrong (tunnel %d, policy %d, app %d, dns %d): the DNS record must come last\n%v", tunnel, policy, app, dns, f.calls)
	}
	// What was asked of Cloudflare.
	if p := f.policies[0]; p["name"] != "lxc-ui "+testHost || p["decision"] != "allow" ||
		p["include"].([]any)[0].(map[string]any)["email"].(map[string]any)["email"] != "admin@example.com" {
		t.Errorf("policy = %v", p)
	}
	if a := f.apps[0]; a["domain"] != testHost || a["type"] != "self_hosted" || a["policies"].([]any)[0].(map[string]any)["id"] != "pol-1" {
		t.Errorf("application = %v", a)
	}
	if r := f.records[0]; r["name"] != testHost || r["content"] != cfTunnel+".cfargotunnel.com" || r["proxied"] != true {
		t.Errorf("record = %v", r)
	}

	// What was written locally.
	cfg, err := config.Load(m.path(pathConfig))
	if err != nil || cfg.Hostname != testHost || cfg.TeamDomain != testTeam || cfg.Audience != cfAud || cfg.IncusURL != config.DefaultIncus {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	yml := m.read(pathTunnelDir + "/config.yml")
	for _, want := range []string{"tunnel: " + cfTunnel, "credentials-file: /etc/cloudflared/" + cfTunnel + ".json", "metrics: 127.0.0.1:20241",
		"  - hostname: " + testHost, "    service: unix:/run/lxc-ui/http.sock", "        required: true", "        teamName: team\n", "          - " + cfAud, "  - service: http_status:404"} {
		if !strings.Contains(yml, want) {
			t.Errorf("config.yml lacks %q:\n%s", want, yml)
		}
	}
	// What edge apply writes is what verify demands: a post-quantum tunnel.
	if ok, why := (&verifier{ctx: ctx, e: m.e}).tunnelPostQuantum(); !ok {
		t.Errorf("verify refuses the tunnel config edge apply wrote: %s\n%s", why, yml)
	}
	var creds map[string]string
	json.Unmarshal([]byte(m.read(pathTunnelDir+"/"+cfTunnel+".json")), &creds)
	if creds["AccountTag"] != cfAccount || creds["TunnelID"] != cfTunnel || creds["TunnelSecret"] != f.secrets[0] {
		t.Errorf("credentials file = %v", creds)
	}
	if fi, _ := os.Stat(m.path(pathTunnelDir + "/" + cfTunnel + ".json")); fi.Mode().Perm() != 0o400 {
		t.Errorf("credentials mode = %v", fi.Mode().Perm())
	}

	// The API token is nowhere: not in the output, not in any file.
	if strings.Contains(out, cfToken) {
		t.Error("the token was printed")
	}
	filepath.WalkDir(m.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		// The two "binaries" of the fabricated machine are copies of this
		// test executable, which holds the test token as a constant.
		if rel := strings.TrimPrefix(path, m.root); rel == pathApp || rel == pathCtl {
			return nil
		}
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), cfToken) {
			t.Errorf("the token was written to %s", strings.TrimPrefix(path, m.root))
		}
		return nil
	})

	// Idempotent: a second run creates nothing.
	posts := f.count("POST ")
	code, out = m.run("edge", "apply", "--hostname", testHost, "--email", "admin@example.com")
	if code != 0 || f.count("POST ") != posts || strings.Count(out, "(already in place") != 4 {
		t.Fatalf("second run: %d, %d new POSTs\n%s", code, f.count("POST ")-posts, out)
	}
}

// An account-owned token (cfat_...) is refused by /user/tokens/verify and
// verified through its account instead. Found on the first real install.
func TestEdgeApplyAcceptsAnAccountToken(t *testing.T) {
	m, f := newEdge(t)
	f.accountToken = true
	var slept time.Duration
	m.e.Sleep = func(d time.Duration) { slept += d }
	code, out := m.run("edge", "apply", "--hostname", testHost, "--email", "admin@example.com")
	if code != 0 || f.index("GET /accounts/"+cfAccount+"/tokens/verify") < 0 {
		t.Fatalf("edge apply with an account token: %d\n%s\n%v", code, out, f.calls)
	}
	// A new DNS record is left to settle before verify looks it up.
	if slept != dnsSettle || !strings.Contains(out, "wait          60 s for the record") {
		t.Fatalf("slept %v after creating the record\n%s", slept, out)
	}
	slept = 0
	if code, _ := m.run("edge", "apply", "--hostname", testHost, "--email", "admin@example.com"); code != 0 || slept != 0 {
		t.Fatalf("second run: %d, slept %v for a record already in place", code, slept)
	}
}

// The admin email edge apply allowed is not handed back to the operator as
// a todo when that person is added as a tenant. Found on the first real
// install.
func TestTenantAddKnowsTheInstallerAllowedTheAdmin(t *testing.T) {
	m, _ := newEdge(t)
	if code, out := m.run("edge", "apply", "--hostname", testHost, "--email", "Admin@Example.com"); code != 0 {
		t.Fatalf("edge apply: %d\n%s", code, out)
	}
	code, out := m.run("tenant", "add", "admin@example.com")
	if code != 0 || strings.Contains(out, "todo") || !strings.Contains(out, "admin@example.com is in the Access policy: the installer put it there") {
		t.Fatalf("tenant add of the admin: %d\n%s", code, out)
	}
	code, out = m.run("tenant", "add", "bob@example.com")
	if code != 0 || !strings.Contains(out, "todo          allow bob@example.com in the Access policy") {
		t.Fatalf("tenant add of someone else: %d\n%s", code, out)
	}
}

// A hostname that starts with lxc-ui gets no second prefix; a tunnel an
// older install named the old way is found and kept.
func TestTunnelNameIsNotDoubled(t *testing.T) {
	for host, want := range map[string][2]string{
		"lxc.example.com":         {"lxc-ui-lxc.example.com", ""},
		"lxc-ui-test.example.com": {"lxc-ui-test.example.com", "lxc-ui-lxc-ui-test.example.com"},
		"lxc-ui.example.com":      {"lxc-ui.example.com", "lxc-ui-lxc-ui.example.com"},
	} {
		if n, l := tunnelNames(host); n != want[0] || l != want[1] {
			t.Errorf("tunnelNames(%s) = %q, %q; want %q, %q", host, n, l, want[0], want[1])
		}
	}
	m, f := newEdge(t)
	m.write(pathTunnelDir+"/"+cfTunnel+".json", "{}\n", 0o400)
	f.tunnels = []map[string]string{{"id": cfTunnel, "name": "lxc-ui-lxc-ui-test.example.com"}}
	code, out := m.run("edge", "apply", "--hostname", "lxc-ui-test.example.com", "--email", "admin@example.com")
	if code != 0 || !strings.Contains(out, "tunnel lxc-ui-lxc-ui-test.example.com (already in place)") || f.count("POST /accounts/"+cfAccount+"/cfd_tunnel") != 0 {
		t.Fatalf("legacy tunnel not reused: %d\n%s", code, out)
	}
}

func TestEdgeApplyStopsBeforeDNSWhenSomethingIsWrong(t *testing.T) {
	cases := map[string]struct {
		prep func(m *machine, f *fakeCloudflare)
		want string
	}{
		"token not active":         {func(m *machine, f *fakeCloudflare) { f.tokenStatus = "disabled" }, "the API token is disabled"},
		"account token not active": {func(m *machine, f *fakeCloudflare) { f.accountToken, f.tokenStatus = true, "disabled" }, "the API token is disabled"},
		"token wrong":              {func(m *machine, f *fakeCloudflare) { m.e.Getenv = func(string) string { return "wrong-token" } }, "the API token was refused"},
		"no token":                 {func(m *machine, f *fakeCloudflare) { m.e.Getenv = func(string) string { return "" } }, "CLOUDFLARE_API_TOKEN"},
		"zero trust never set up":  {func(m *machine, f *fakeCloudflare) { f.orgMissing = true }, "cannot read the Zero Trust team domain"},
		"tunnel exists without its secret here": {func(m *machine, f *fakeCloudflare) {
			f.tunnels = []map[string]string{{"id": cfTunnel, "name": "lxc-ui-" + testHost}}
		}, "its secret is not on this machine"},
		"hostname already points elsewhere": {func(m *machine, f *fakeCloudflare) {
			f.records = []map[string]any{{"id": "old", "type": "A", "content": "203.0.113.9"}}
		}, "already has a A record pointing at 203.0.113.9"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m, f := newEdge(t)
			c.prep(m, f)
			code, out := m.run("edge", "apply", "--hostname", testHost, "--email", "admin@example.com")
			if code == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if n := f.count("POST /zones/"); n != 0 {
				t.Error("a DNS record was created although the run failed")
			}
			if len(f.records) > 0 && f.records[0]["content"] != "203.0.113.9" {
				t.Error("an existing DNS record was overwritten")
			}
			if strings.Contains(out, cfToken) {
				t.Error("the token was printed")
			}
		})
	}
}

func TestEdgeApplyValidatesItsArguments(t *testing.T) {
	m, f := newEdge(t)
	for _, args := range [][]string{
		{"edge", "apply"},
		{"edge", "apply", "--hostname", "https://lxc.example.com", "--email", "a@example.com"},
		{"edge", "apply", "--hostname", "lxc.example.com;id", "--email", "a@example.com"},
		{"edge", "apply", "--hostname", "localhost", "--email", "a@example.com"},
		{"edge", "apply", "--hostname", testHost, "--email", "not-an-email"},
		{"edge", "apply", "--hostname", testHost},
	} {
		if code, _ := m.run(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("invalid arguments reached Cloudflare: %v", f.calls)
	}
}

func TestValidUUID(t *testing.T) {
	if !validUUID(cfTunnel) {
		t.Error("a real tunnel id was refused")
	}
	for _, bad := range []string{"", "x", cfTunnel + "x", strings.ToUpper(cfTunnel), "6ff42ae2-765d-4adf-8112-31c55c1551e/", "../../../etc/cloudflared/aaaaaaaaaaaaa"} {
		if validUUID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
