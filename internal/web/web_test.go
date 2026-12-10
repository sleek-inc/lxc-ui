package web

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/csrf"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/identity/identitytest"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

const (
	alice = "alice@example.com"
	bob   = "bob@example.com"
	host  = "lxc.example.com"
)

type world struct {
	t       *testing.T
	d       *incusfake.Daemon
	s       *Server
	signer  *identitytest.Signer
	mapPath string
	audit   *audit.Log
	logs    *bytes.Buffer
	now     time.Time
}

// newWorld builds the whole stack: a fake daemon, two provisioned tenants,
// the real client with their certificates, a verifier on a test key, and the
// console. alice may hold 3 instances and 2 GiB.
func newWorld(t *testing.T) *world {
	t.Helper()
	d, err := incusfake.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	dir := t.TempDir()
	st := tenancy.Store{Dir: filepath.Join(dir, "tenants"), UID: -1, GID: -1}
	for _, p := range []string{"alice", "bob"} {
		if _, err := tenancy.Ensure(context.Background(), d.Admin(), st, tenancy.Spec{Project: p, Containers: 3, Memory: "2GiB"}, false); err != nil {
			t.Fatal(err)
		}
	}
	pin := filepath.Join(dir, "server.crt")
	os.WriteFile(pin, d.ServerCertPEM, 0o644)
	w := &world{t: t, d: d, signer: identitytest.New(), mapPath: filepath.Join(dir, "tenants.map"), logs: &bytes.Buffer{},
		now: time.Now().UTC().Truncate(time.Second)}
	w.writeMap("alice@example.com alice\nbob@example.com bob\n")
	v, err := identity.NewVerifier(identity.Config{Issuer: identitytest.Issuer, Audience: identitytest.Audience,
		Keys: w.signer.Keys(), Tenants: identity.NewTenantMap(w.mapPath)})
	if err != nil {
		t.Fatal(err)
	}
	protector, _ := csrf.NewRandom()
	w.audit = audit.Open(filepath.Join(dir, "audit.log"), nil)
	w.s, err = New(Config{
		Hostname: host, Images: []string{"debian/13", "ubuntu/24.04", "alpine/3.22"},
		MemoryOptions: []int64{512 << 20, 1 << 30, 2 << 30, 4 << 30},
		Verifier:      v, Incus: &incus.CertConnector{BaseURL: d.URL, ServerCert: pin, Dir: st.Dir},
		Audit: w.audit, CSRF: protector, Log: log.New(w.logs, "", 0), Now: func() time.Time { return w.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) writeMap(body string) {
	w.t.Helper()
	tmp := w.mapPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o640); err != nil {
		w.t.Fatal(err)
	}
	// Make sure the change is visible even on a coarse filesystem clock.
	stamp := time.Now().Add(time.Duration(len(body)) * time.Second)
	os.Chtimes(tmp, stamp, stamp)
	if err := os.Rename(tmp, w.mapPath); err != nil {
		w.t.Fatal(err)
	}
}

type resp struct {
	code int
	body string
	h    http.Header
}

func (w *world) do(r *http.Request) resp {
	rec := httptest.NewRecorder()
	w.s.ServeHTTP(rec, r)
	return resp{rec.Code, rec.Body.String(), rec.Header()}
}

func (w *world) get(email, path string) resp {
	r := httptest.NewRequest("GET", path, nil)
	if email != "" {
		r.Header.Set(identity.Header, w.signer.Token(email))
	}
	return w.do(r)
}

var tokenRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// token loads a page as email and returns the form token on it.
func (w *world) token(email, path string) string {
	w.t.Helper()
	m := tokenRE.FindStringSubmatch(w.get(email, path).body)
	if m == nil {
		w.t.Fatalf("no form token on %s for %s", path, email)
	}
	return m[1]
}

func (w *world) postRaw(email, path string, form url.Values, mut func(*http.Request)) resp {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+host)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if email != "" {
		r.Header.Set(identity.Header, w.signer.Token(email))
	}
	if mut != nil {
		mut(r)
	}
	return w.do(r)
}

// post submits a form the way a browser would after loading tokenPage.
func (w *world) post(email, path, tokenPage string, kv ...string) resp {
	w.t.Helper()
	form := url.Values{"csrf": {w.token(email, tokenPage)}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return w.postRaw(email, path, form, nil)
}

func (w *world) launch(email, project, name string, mem int64) {
	w.t.Helper()
	p := "/p/" + project + "/instances/new"
	r := w.post(email, p, p, "name", name, "image", "debian/13", "memory", itoa(mem))
	if r.code != http.StatusSeeOther {
		w.t.Fatalf("launch %s: %d\n%s", name, r.code, r.body)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func has(t *testing.T, r resp, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(r.body, want) {
			t.Errorf("page lacks %q\n%s", want, r.body)
		}
	}
}

func lacks(t *testing.T, r resp, nots ...string) {
	t.Helper()
	for _, not := range nots {
		if strings.Contains(r.body, not) {
			t.Errorf("page contains %q", not)
		}
	}
}

// ---- identity: no route answers without a verified token ----

var allRoutes = []struct{ method, path string }{
	{"GET", "/"},
	{"GET", "/static/app.css"}, {"GET", "/static/bundle.css"}, {"GET", "/static/tokens.css"}, {"GET", "/static/app.js"},
	{"GET", "/static/Inter-latin.woff2"}, {"GET", "/static/JetBrainsMono-latin.woff2"}, {"GET", "/static/FONTS-LICENSE.txt"},
	{"GET", "/p/alice/instances"}, {"GET", "/p/alice/instances/new"}, {"POST", "/p/alice/instances/new"},
	{"GET", "/p/alice/instances/web-01"}, {"POST", "/p/alice/instances/web-01"},
	{"GET", "/p/alice/instances/web-01/snapshots"}, {"POST", "/p/alice/instances/web-01/snapshots"},
	{"GET", "/p/alice/instances/web-01/config"}, {"GET", "/p/alice/instances/web-01/activity"},
	{"GET", "/p/alice/volumes"}, {"GET", "/p/alice/volumes/data"},
	{"GET", "/p/alice/activity"}, {"GET", "/p/alice/limits"},
	{"GET", "/nope"}, {"GET", "/healthz"}, {"GET", "/p/alice"}, {"GET", "/favicon.ico"}, {"GET", "/.env"},
	{"PUT", "/p/alice/instances/web-01"}, {"DELETE", "/p/alice/instances/web-01"}, {"HEAD", "/p/alice/instances"},
}

func TestNoRouteAnswersWithoutAVerifiedToken(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	other := identitytest.New()
	expired := w.signer.Sign(map[string]any{"iss": identitytest.Issuer, "aud": identitytest.Audience, "email": alice, "exp": time.Now().Add(-time.Minute).Unix()})
	wrongAud := w.signer.Sign(map[string]any{"iss": identitytest.Issuer, "aud": "another-app", "email": alice, "exp": time.Now().Add(time.Hour).Unix()})
	wrongIss := w.signer.Sign(map[string]any{"iss": "https://evil.cloudflareaccess.com", "aud": identitytest.Audience, "email": alice, "exp": time.Now().Add(time.Hour).Unix()})
	attempts := map[string]func(*http.Request){
		"no token":                  func(r *http.Request) {},
		"token from an unknown key": func(r *http.Request) { r.Header.Set(identity.Header, other.Token(alice)) },
		"expired token":             func(r *http.Request) { r.Header.Set(identity.Header, expired) },
		"token for another app":     func(r *http.Request) { r.Header.Set(identity.Header, wrongAud) },
		"token from another team":   func(r *http.Request) { r.Header.Set(identity.Header, wrongIss) },
		"plain email header":        func(r *http.Request) { r.Header.Set("Cf-Access-Authenticated-User-Email", alice) },
		"token in a cookie only": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: w.signer.Token(alice)})
		},
		"valid login, no project": func(r *http.Request) { r.Header.Set(identity.Header, w.signer.Token("mallory@example.com")) },
		"garbage":                 func(r *http.Request) { r.Header.Set(identity.Header, "a.b.c") },
	}
	before := len(w.d.Calls())
	for name, prep := range attempts {
		for _, rt := range allRoutes {
			var body io.Reader
			if rt.method == "POST" {
				body = strings.NewReader("do=delete&confirm=web-01&name=x&image=debian/13&memory=536870912")
			}
			r := httptest.NewRequest(rt.method, rt.path, body)
			if rt.method == "POST" {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			prep(r)
			got := w.do(r)
			if got.code != http.StatusForbidden {
				t.Errorf("%s: %s %s = %d, want 403", name, rt.method, rt.path, got.code)
			}
			if rt.method != "HEAD" && got.body != forbiddenBody {
				t.Errorf("%s: %s %s leaked a body: %q", name, rt.method, rt.path, got.body)
			}
			if got.h.Get("Content-Security-Policy") != csp {
				t.Errorf("%s: %s %s: 403 without the security headers", name, rt.method, rt.path)
			}
		}
	}
	if n := len(w.d.Calls()) - before; n != 0 {
		t.Errorf("%d engine calls were made for refused requests", n)
	}
	if got := w.d.InstanceNames("alice"); !reflect.DeepEqual(got, []string{"web-01"}) {
		t.Errorf("a refused request changed alice's instances: %v", got)
	}
}

// With a valid token every listed address answers, so the 403s above are
// about identity and not about broken routes.
func TestEveryRouteAnswersWithAValidToken(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	for _, rt := range allRoutes {
		if rt.method != "GET" && rt.method != "HEAD" {
			continue
		}
		r := httptest.NewRequest(rt.method, rt.path, nil)
		r.Header.Set(identity.Header, w.signer.Token(alice))
		got := w.do(r)
		want := http.StatusOK
		switch rt.path {
		case "/":
			want = http.StatusSeeOther
		case "/nope", "/healthz", "/p/alice", "/favicon.ico", "/.env", "/p/alice/volumes/data":
			want = http.StatusNotFound
		}
		if got.code != want {
			t.Errorf("%s %s = %d, want %d", rt.method, rt.path, got.code, want)
		}
	}
	for _, m := range []string{"PUT", "DELETE", "PATCH"} {
		r := httptest.NewRequest(m, "/p/alice/instances/web-01", nil)
		r.Header.Set(identity.Header, w.signer.Token(alice))
		if got := w.do(r); got.code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 405", m, got.code)
		}
	}
}

// ---- tenancy: the project comes from the identity, never the URL ----

func TestOneTenantCannotAddressAnother(t *testing.T) {
	w := newWorld(t)
	w.launch(bob, "bob", "api-01", 512<<20)
	w.launch(alice, "alice", "web-01", 512<<20)
	aliceToken := w.token(alice, "/p/alice/instances/web-01")
	before := len(w.d.Calls())

	for _, p := range []string{"/p/bob/instances", "/p/bob/instances/api-01", "/p/bob/instances/api-01/config",
		"/p/bob/activity", "/p/bob/limits", "/p/bob/volumes", "/p/bob/instances/new",
		"/p/default/instances", "/p/nobody/instances", "/p/ALICE/instances", "/p/alice%2f..%2fbob/instances", "/p//instances"} {
		got := w.get(alice, p)
		if got.code != http.StatusForbidden && got.code != http.StatusNotFound && got.code != http.StatusTemporaryRedirect {
			t.Errorf("alice GET %s = %d", p, got.code)
		}
		lacks(t, got, "api-01")
	}
	// The same 403 whether the other project exists or not.
	if a, b := w.get(alice, "/p/bob/instances"), w.get(alice, "/p/nobody/instances"); a.code != 403 || b.code != 403 || a.body != b.body {
		t.Errorf("existing and missing foreign projects answer differently: %d/%d", a.code, b.code)
	}
	// alice's own valid form token does not open bob's project.
	for _, form := range []url.Values{
		{"csrf": {aliceToken}, "do": {"delete"}, "confirm": {"api-01"}},
		{"csrf": {aliceToken}, "do": {"stop"}},
	} {
		if got := w.postRaw(alice, "/p/bob/instances/api-01", form, nil); got.code != http.StatusForbidden {
			t.Errorf("alice POST to bob's instance = %d", got.code)
		}
	}
	if got := w.postRaw(alice, "/p/bob/instances/new", url.Values{"csrf": {aliceToken}, "name": {"evil"}, "image": {"debian/13"}, "memory": {"536870912"}}, nil); got.code != http.StatusForbidden {
		t.Errorf("alice launching in bob = %d", got.code)
	}
	for _, c := range w.d.Calls()[before:] {
		if strings.Contains(c, "bob") {
			t.Errorf("alice's requests reached the engine for bob: %s", c)
		}
	}
	if got := w.d.InstanceNames("bob"); !reflect.DeepEqual(got, []string{"api-01"}) {
		t.Errorf("bob's instances = %v", got)
	}
	// bob's instance does not exist inside alice's project either.
	if got := w.get(alice, "/p/alice/instances/api-01"); got.code != http.StatusNotFound {
		t.Errorf("alice GET her own project's api-01 = %d, want 404", got.code)
	}
	// A project name smuggled in a form field or the query changes nothing.
	form := url.Values{"csrf": {w.token(alice, "/p/alice/instances/new")}, "name": {"web-02"}, "image": {"debian/13"}, "memory": {"536870912"}, "project": {"bob"}}
	if got := w.postRaw(alice, "/p/alice/instances/new?project=bob", form, nil); got.code != http.StatusSeeOther {
		t.Fatalf("launch = %d", got.code)
	}
	if got := w.d.InstanceNames("alice"); !reflect.DeepEqual(got, []string{"web-01", "web-02"}) {
		t.Errorf("alice's instances = %v", got)
	}
	if got := w.d.InstanceNames("bob"); len(got) != 1 {
		t.Errorf("a smuggled project name reached bob: %v", got)
	}
	// Activity is per project.
	has(t, w.get(alice, "/p/alice/activity"), "web-01", "web-02")
	lacks(t, w.get(alice, "/p/alice/activity"), "api-01", bob)
	lacks(t, w.get(bob, "/p/bob/activity"), "web-01", alice)
}

func TestRemovingATenantLocksThemOutAtOnce(t *testing.T) {
	w := newWorld(t)
	if got := w.get(bob, "/p/bob/instances"); got.code != 200 {
		t.Fatalf("bob before removal = %d", got.code)
	}
	w.writeMap("alice@example.com alice\n")
	if got := w.get(bob, "/p/bob/instances"); got.code != 403 {
		t.Fatalf("bob after removal = %d", got.code)
	}
	if got := w.get(alice, "/p/alice/instances"); got.code != 200 {
		t.Fatalf("alice after bob's removal = %d", got.code)
	}
	// A broken map refuses everyone.
	w.writeMap("alice@example.com alice\nalice@example.com bob\n")
	if got := w.get(alice, "/p/alice/instances"); got.code != 403 {
		t.Fatalf("alice with a duplicated map line = %d", got.code)
	}
}

// ---- CSRF ----

func TestStateChangesNeedAFormTokenFromThisOrigin(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	path := "/p/alice/instances/web-01"
	good := w.token(alice, path)
	bobs := w.token(bob, "/p/bob/instances/new")
	form := func(tok string) url.Values { return url.Values{"csrf": {tok}, "do": {"delete"}, "confirm": {"web-01"}} }

	cases := map[string]resp{
		"no token":           w.postRaw(alice, path, url.Values{"do": {"delete"}, "confirm": {"web-01"}}, nil),
		"empty token":        w.postRaw(alice, path, form(""), nil),
		"made-up token":      w.postRaw(alice, path, form("1.2.3"), nil),
		"bob's token":        w.postRaw(alice, path, form(bobs), nil),
		"token in the query": w.postRaw(alice, path+"?csrf="+url.QueryEscape(good), url.Values{"do": {"delete"}, "confirm": {"web-01"}}, nil),
		"another origin":     w.postRaw(alice, path, form(good), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }),
		"http origin":        w.postRaw(alice, path, form(good), func(r *http.Request) { r.Header.Set("Origin", "http://"+host) }),
		"cross-site fetch": w.postRaw(alice, path, form(good), func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}),
		"same-site sibling": w.postRaw(alice, path, form(good), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }),
		"opaque origin, cross-site": w.postRaw(alice, path, form(good), func(r *http.Request) {
			r.Header.Set("Origin", "null")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}),
		"opaque origin, no fetch metadata": w.postRaw(alice, path, form(good), func(r *http.Request) {
			r.Header.Set("Origin", "null")
			r.Header.Del("Sec-Fetch-Site")
		}),
		"json body":       w.postRaw(alice, path, form(good), func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }),
		"text/plain body": w.postRaw(alice, path, form(good), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }),
	}
	for name, got := range cases {
		if got.code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, got.code)
		}
		// The person is signed in, so the page says the change was refused,
		// not the sign-in, and does not say why.
		if !strings.Contains(got.body, "Change refused") || !strings.Contains(got.body, "Nothing was changed.") ||
			strings.Contains(got.body, "did not accept your sign-in") {
			t.Errorf("%s: refusal page does not explain itself:\n%s", name, got.body)
		}
	}
	if !strings.Contains(w.logs.String(), `403 POST /p/alice/instances/web-01: alice@example.com: post from origin "null"`) {
		t.Errorf("the log does not name the refused origin:\n%s", w.logs)
	}
	if got := w.d.InstanceNames("alice"); len(got) != 1 {
		t.Fatalf("a forged post deleted the instance: %v", got)
	}
	// An oversized form is refused too.
	big := form(good)
	big.Set("pad", strings.Repeat("x", maxForm))
	if got := w.postRaw(alice, path, big, nil); got.code != http.StatusForbidden {
		t.Errorf("oversized form: %d", got.code)
	}
	// And the genuine form works.
	if got := w.postRaw(alice, path, form(good), nil); got.code != http.StatusSeeOther {
		t.Fatalf("genuine post: %d", got.code)
	}
	if got := w.d.InstanceNames("alice"); len(got) != 0 {
		t.Fatalf("genuine delete left %v", got)
	}
}

// A browser's own form post must get through. Go test clients send no
// Origin at all, which hid that every browser post was refused while the
// console sent Referrer-Policy: no-referrer: browsers then send
// "Origin: null" even to the page's own origin.
func TestFormPostsFromABrowserAreAccepted(t *testing.T) {
	w := newWorld(t)
	page := w.get(alice, "/p/alice/instances/new")
	if rp := page.h.Get("Referrer-Policy"); rp != "same-origin" {
		t.Fatalf("Referrer-Policy %q: browsers send Origin: null on form posts unless it lets the origin through", rp)
	}
	for name, origin := range map[string]string{
		// What Chromium and Firefox send under same-origin.
		"this origin": "https://" + host,
		// What they send when a setting or an extension is stricter.
		"withheld origin": "null",
	} {
		vm := strings.ReplaceAll(name, " ", "-")
		form := url.Values{"csrf": {w.token(alice, "/p/alice/instances/new")}, "name": {vm}, "image": {"debian/13"}, "memory": {"536870912"}}
		got := w.postRaw(alice, "/p/alice/instances/new", form, func(r *http.Request) {
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		})
		if got.code != http.StatusSeeOther {
			t.Errorf("%s: launch answered %d, want 303:\n%s\n%s", name, got.code, got.body, w.logs)
		}
	}
}

// ---- screens ----

func TestHomeRedirectsToTheInstanceList(t *testing.T) {
	w := newWorld(t)
	got := w.get(alice, "/")
	if got.code != http.StatusSeeOther || got.h.Get("Location") != "/p/alice/instances" {
		t.Fatalf("/ = %d %q", got.code, got.h.Get("Location"))
	}
	if got := w.get(bob, "/"); got.h.Get("Location") != "/p/bob/instances" {
		t.Fatalf("bob's home = %q", got.h.Get("Location"))
	}
}

func TestEmptyInstanceListTeachesTheFirstStep(t *testing.T) {
	w := newWorld(t)
	got := w.get(alice, "/p/alice/instances")
	has(t, got, `<h1>Instances</h1><span class="lx-count">0 of 3</span>`, `<h2>No instances in project alice</h2>`,
		`href="/p/alice/instances/new"`, `<code>incus launch images:debian/13 web-01 --project alice</code>`,
		`<li aria-current="page">instances</li>`, `<span class="lx-scope-name">alice</span>`, alice,
		`<a href="/p/alice/instances" aria-current="page">Instances</a>`, `<a href="/p/alice/volumes">Volumes</a>`,
		`<a href="/p/alice/activity">Activity</a>`, `<a href="/p/alice/limits">Limits</a>`)
	lacks(t, got, "<table", `name="q"`)
}

func TestLaunchFlow(t *testing.T) {
	w := newWorld(t)
	form := w.get(alice, "/p/alice/instances/new")
	has(t, form, `<h1>Launch instance</h1>`, `name="name" value="web-01"`, `<option value="debian/13" selected>`, `<option value="alpine/3.22">`,
		`<option value="1073741824" selected>1 GiB</option>`, `<option value="536870912">512 MiB</option>`,
		`After this launch, project alice will have 1 GiB of memory and 2 instance slots left.`,
		`<code>incus launch images:debian/13 web-01 --project alice -c limits.memory=1GiB</code>`,
		`>Launch instance</button>`, `href="/p/alice/instances">Cancel</a>`, `<li aria-current="page">new</li>`)

	p := "/p/alice/instances/new"
	got := w.post(alice, p, p, "name", "web-01", "image", "alpine/3.22", "memory", "536870912")
	if got.code != http.StatusSeeOther || got.h.Get("Location") != "/p/alice/instances/web-01?did=launch" {
		t.Fatalf("launch = %d %q\n%s", got.code, got.h.Get("Location"), got.body)
	}
	detail := w.get(alice, "/p/alice/instances/web-01?did=launch")
	has(t, detail, `<h1>web-01</h1><span class="lx-status lx-status--running">running</span>`, `web-01 is running.`,
		`<dt>Image</dt><dd>alpine/3.22</dd>`, `<button class="lx-copy" type="button">10.42.0.`, `<dt>UID base</dt>`, `38 MiB of 512 MiB`,
		`<dt>Privileged</dt><dd>no</dd>`, `<code>incus exec web-01 --project alice -- sh</code>`,
		`value="restart">Restart</button>`, `lx-btn--primary" type="submit" name="do" value="stop">Stop</button>`,
		`<a href="/p/alice/instances/web-01" aria-current="page">Overview</a>`, `<a href="/p/alice/instances/web-01/snapshots">Snapshots</a>`,
		`<li><a href="/p/alice/instances">instances</a></li><li aria-current="page">web-01</li>`,
		`aria-label="Danger zone"`, `Deletes web-01, its disk and its 0 snapshots. This cannot be undone.`,
		`placeholder="Type web-01"`, `pattern="web-01"`, `>Delete web-01</button>`)

	list := w.get(alice, "/p/alice/instances")
	has(t, list, `<span class="lx-count">1 of 3</span>`, `<a class="lx-name" href="/p/alice/instances/web-01">web-01</a>`,
		`<th class="lx-num">CPU</th>`, `<td class="lx-num">38 MiB of 512 MiB</td>`, `name="q"`, `<span class="lx-kbd">/</span>`)
	if n := strings.Count(list.body, "<th>") + strings.Count(list.body, "<th "); n != 7 {
		t.Errorf("the instance table has %d columns, want 7", n)
	}
	has(t, w.get(alice, "/p/alice/activity"), `<td>launch alpine/3.22</td>`, `web-01`, alice, `just now`)
}

func TestLaunchIsCheckedOnTheServer(t *testing.T) {
	w := newWorld(t)
	p := "/p/alice/instances/new"
	w.launch(alice, "alice", "web-01", 1<<30)
	cases := []struct {
		name          string
		kv            []string
		want          string
		createdByName string
	}{
		{"uppercase name", []string{"name", "Web-02", "image", "debian/13", "memory", "536870912"}, "Use lowercase letters, digits and hyphens", "Web-02"},
		{"shell in the name", []string{"name", "x; rm -rf /", "image", "debian/13", "memory", "536870912"}, "Use lowercase letters", "x"},
		{"path in the name", []string{"name", "../bob", "image", "debian/13", "memory", "536870912"}, "Use lowercase letters", "bob"},
		{"empty name", []string{"name", "", "image", "debian/13", "memory", "536870912"}, "Use lowercase letters", ""},
		{"duplicate name", []string{"name", "web-01", "image", "debian/13", "memory", "536870912"}, "An instance named web-01 already exists in project alice.", ""},
		{"image not offered", []string{"name", "web-02", "image", "evil/1", "memory", "536870912"}, "not one this console offers", "web-02"},
		{"image as a server URL", []string{"name", "web-02", "image", "https://evil.example/img", "memory", "536870912"}, "not one this console offers", "web-02"},
		{"memory not offered", []string{"name", "web-02", "image", "debian/13", "memory", "1"}, "not one this console offers", "web-02"},
		{"memory negative", []string{"name", "web-02", "image", "debian/13", "memory", "-536870912"}, "not one this console offers", "web-02"},
		{"memory over what is left", []string{"name", "web-02", "image", "debian/13", "memory", "2147483648"},
			"Project alice has 1 GiB of memory left. Choose a smaller limit or delete an instance.", "web-02"},
	}
	for _, c := range cases {
		got := w.post(alice, p, p, c.kv...)
		if got.code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d, want 422", c.name, got.code)
		}
		has(t, got, c.want)
	}
	if got := w.d.InstanceNames("alice"); !reflect.DeepEqual(got, []string{"web-01"}) {
		t.Fatalf("a rejected launch created something: %v", got)
	}
	// A value typed into the name field comes back escaped.
	got := w.post(alice, p, p, "name", `"><script>alert(1)</script>`, "image", "debian/13", "memory", "536870912")
	lacks(t, got, "<script>alert(1)")
	has(t, got, "&lt;script&gt;")
}

func TestLimitsStopLaunchesAndSayWhy(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "a", 512<<20)
	w.launch(alice, "alice", "b", 512<<20)
	w.launch(alice, "alice", "c", 512<<20)
	const sentence = "Project alice is at its limit of 3 instances. Delete one or ask your operator to raise the limit."
	list := w.get(alice, "/p/alice/instances")
	has(t, list, sentence, `lx-callout lx-callout--warn`, `<button class="lx-btn lx-btn--primary" type="button" disabled>Launch instance</button>`, `3 of 3`)
	lacks(t, list, `href="/p/alice/instances/new"`)
	form := w.get(alice, "/p/alice/instances/new")
	has(t, form, sentence, `type="submit" disabled>Launch instance</button>`)
	p := "/p/alice/instances/new"
	if got := w.post(alice, p, p, "name", "d", "image", "debian/13", "memory", "536870912"); got.code != http.StatusUnprocessableEntity {
		t.Fatalf("launch at the limit = %d", got.code)
	}
	lim := w.get(alice, "/p/alice/limits")
	has(t, lim, sentence, `<b>Instances</b>3 of 3</span><progress class="lx-meter lx-meter--full" max="3" value="3"`,
		`<b>Memory allocated</b>1.5 GiB of 2 GiB</span><progress class="lx-meter" max="2147483648" value="1610612736"`,
		`<dt>Privileged instances</dt><dd>not allowed</dd>`, `<dt>Nesting</dt><dd>not allowed</dd>`, `<dt>Disk sources</dt><dd>storage pools only</dd>`)
	// Deleting one frees the slot at once.
	path := "/p/alice/instances/c"
	if got := w.post(alice, path, path, "do", "delete", "confirm", "c"); got.code != http.StatusSeeOther {
		t.Fatalf("delete = %d", got.code)
	}
	list = w.get(alice, "/p/alice/instances?did=delete&name=c")
	has(t, list, `c deleted. Its slot and its memory are free again.`, `href="/p/alice/instances/new"`, `2 of 3`)
	lacks(t, list, sentence)

	// Memory can run out before slots do.
	w2 := newWorld(t)
	w2.launch(alice, "alice", "big", 2<<30)
	has(t, w2.get(alice, "/p/alice/instances"), "Project alice has 0 MiB of its 2 GiB of memory left, which is less than the smallest instance.", "disabled>Launch instance")
}

// If the page's own arithmetic were wrong, the engine still refuses.
func TestEngineRefusalIsShownAndRecorded(t *testing.T) {
	w := newWorld(t)
	w.d.SetProjectConfig("alice", "limits.memory", "2GiB")
	w.launch(alice, "alice", "a", 1<<30)
	// Lower the limit behind the console's back, between its check and the engine's.
	p := "/p/alice/instances/new"
	tok := w.token(alice, p)
	w.d.Images["debian/13"] = false
	got := w.postRaw(alice, p, url.Values{"csrf": {tok}, "name": {"b"}, "image": {"debian/13"}, "memory": {"536870912"}}, nil)
	if got.code != http.StatusUnprocessableEntity {
		t.Fatalf("refused launch = %d", got.code)
	}
	has(t, got, `lx-callout lx-callout--danger`, "b was not launched:", "Nothing else was changed.")
	has(t, w.get(alice, "/p/alice/activity"), `<span class="lx-sub">failed: `)
}

// Real Incus reports a project policy violation with code 500. The page must
// show the engine's reason, not claim the engine is unreachable.
func TestEnginePolicyRefusalIsExplainedNotCalledAnOutage(t *testing.T) {
	w := newWorld(t)
	// Someone removed security.idmap.isolated from the project's profile.
	// The project policy still demands it, so the engine refuses the launch.
	if err := w.d.Admin().PutProfile(context.Background(), "alice", "default", incus.Profile{
		Devices: map[string]map[string]string{"root": {"type": "disk", "path": "/", "pool": "default"}}}); err != nil {
		t.Fatal(err)
	}
	p := "/p/alice/instances/new"
	got := w.post(alice, p, p, "name", "web-01", "image", "debian/13", "memory", "536870912")
	if got.code != http.StatusUnprocessableEntity {
		t.Fatalf("policy refusal = %d, want 422", got.code)
	}
	has(t, got, `lx-callout lx-callout--danger`, "web-01 was not launched:", "Non-isolated containers are forbidden", "Nothing else was changed.")
	lacks(t, got, "cannot reach the container engine")
	if got := w.d.InstanceNames("alice"); len(got) != 0 {
		t.Fatalf("a refused launch created %v", got)
	}
}

func TestDeleteNeedsTheTypedNameCheckedOnTheServer(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	w.launch(alice, "alice", "web-02", 512<<20)
	path := "/p/alice/instances/web-01"
	for _, typed := range []string{"", "web-0", "web-011", "WEB-01", " web-01", "web-01 ", "web-02", "*", "web-01\n"} {
		got := w.post(alice, path, path, "do", "delete", "confirm", typed)
		if got.code != http.StatusUnprocessableEntity {
			t.Errorf("delete with %q typed = %d, want 422", typed, got.code)
		}
		has(t, got, "Type web-01 exactly to delete it. Nothing was deleted.")
	}
	// No confirm field at all, as a script would send it.
	if got := w.post(alice, path, path, "do", "delete"); got.code != http.StatusUnprocessableEntity {
		t.Errorf("delete without a confirm field = %d", got.code)
	}
	if got := w.d.InstanceNames("alice"); len(got) != 2 {
		t.Fatalf("an unconfirmed delete went through: %v", got)
	}
	got := w.post(alice, path, path, "do", "delete", "confirm", "web-01")
	if got.code != http.StatusSeeOther || got.h.Get("Location") != "/p/alice/instances?did=delete&name=web-01" {
		t.Fatalf("confirmed delete = %d %q", got.code, got.h.Get("Location"))
	}
	if got := w.d.InstanceNames("alice"); !reflect.DeepEqual(got, []string{"web-02"}) {
		t.Fatalf("after delete: %v", got)
	}
	if got := w.get(alice, path); got.code != http.StatusNotFound {
		t.Errorf("deleted instance page = %d", got.code)
	}
	has(t, w.get(alice, "/p/alice/activity"), `<td>delete</td>`)
	// An action the console does not offer is refused.
	p2 := "/p/alice/instances/web-02"
	if got := w.post(alice, p2, p2, "do", "freeze"); got.code != http.StatusUnprocessableEntity {
		t.Errorf("unknown action = %d", got.code)
	}
}

func TestStartStopRestart(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	path := "/p/alice/instances/web-01"
	got := w.post(alice, path, path, "do", "stop")
	if got.code != http.StatusSeeOther || got.h.Get("Location") != path+"?did=stop" {
		t.Fatalf("stop = %d %q", got.code, got.h.Get("Location"))
	}
	page := w.get(alice, path+"?did=stop")
	has(t, page, `lx-status lx-status--stopped">stopped</span>`, `web-01 stopped. Its disk and snapshots are kept.`, `none while stopped`,
		`value="start">Start</button>`, `<code>incus start web-01 --project alice</code>`, `0 MiB of 512 MiB`)
	lacks(t, page, `value="restart"`)
	// Stopping a stopped instance is refused by the engine and explained.
	got = w.post(alice, path, path, "do", "stop")
	if got.code != http.StatusConflict {
		t.Fatalf("second stop = %d", got.code)
	}
	has(t, got, "web-01 could not stop: The instance is already stopped. Nothing else was changed.")
	if got := w.post(alice, path, path, "do", "start"); got.code != http.StatusSeeOther {
		t.Fatalf("start = %d", got.code)
	}
	if got := w.post(alice, path, path, "do", "restart"); got.code != http.StatusSeeOther {
		t.Fatalf("restart = %d", got.code)
	}
	has(t, w.get(alice, path+"?did=restart"), "web-01 restarted.", `lx-status--running`)
	act := w.get(alice, path+"/activity")
	has(t, act, `<td>restart</td>`, `<td>start</td>`, `<td>stop</td>`, `<td>launch debian/13</td>`, `<li aria-current="page">activity</li>`,
		`<a href="/p/alice/instances/web-01/activity" aria-current="page">Activity</a>`)
}

func TestSnapshotsTab(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "db-01", 512<<20)
	path := "/p/alice/instances/db-01/snapshots"
	empty := w.get(alice, path)
	has(t, empty, `<h2>No snapshots of db-01</h2>`, `>Create snapshot</button>`, `<code>incus snapshot create db-01 --project alice</code>`,
		`<li><a href="/p/alice/instances/db-01">db-01</a></li><li aria-current="page">snapshots</li>`,
		`<a href="/p/alice/instances/db-01/snapshots" aria-current="page">Snapshots</a>`)
	got := w.post(alice, path, path)
	if got.code != http.StatusSeeOther || got.h.Get("Location") != path+"?did=snapshot&snap=snap0" {
		t.Fatalf("snapshot = %d %q", got.code, got.h.Get("Location"))
	}
	w.post(alice, path, path)
	page := w.get(alice, path+"?did=snapshot&snap=snap1")
	has(t, page, "Snapshot snap1 of db-01 created.", `<button class="lx-copy" type="button">snap0</button>`, `snap1`, `<td class="lx-num">12 MiB</td>`,
		`<th>Name</th><th>Instance</th><th>Created</th><th class="lx-num">Size</th>`, `</button></td><td>db-01</td>`)
	has(t, w.get(alice, "/p/alice/instances/db-01"), "Deletes db-01, its disk and its 2 snapshots (24 MiB). This cannot be undone.")
	has(t, w.get(alice, path+"?q=snap1"), "snap1")
	lacks(t, w.get(alice, path+"?q=snap1"), `">snap0</button>`)
	has(t, w.get(alice, "/p/alice/activity"), `<td>snapshot snap0</td>`)
}

func TestConfigTabShowsThePolicyFixedSettings(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 1<<30)
	got := w.get(alice, "/p/alice/instances/web-01/config")
	lacks(t, got, `class="lx-cmd"`)
	has(t, got, `<dt>limits.memory</dt><dd>1GiB</dd>`, `<dt>security.privileged</dt><dd>false</dd>`,
		`<dt>security.idmap.isolated</dt><dd>true</dd>`, `<dt>security.nesting</dt><dd>false</dd>`,
		`The three security settings are fixed by project policy. Only your operator can change them.`,
		`<li aria-current="page">config</li>`)
	// The note is part of the tab body: it comes after the tabs.
	if strings.Index(got.body, `class="lx-callout"`) < strings.Index(got.body, `class="lx-tabs"`) {
		t.Error("the policy note is above the tabs")
	}
}

func TestVolumesIsAnEmptyState(t *testing.T) {
	w := newWorld(t)
	got := w.get(alice, "/p/alice/volumes")
	has(t, got, `<h1>Volumes</h1><span class="lx-count">0</span>`, `<h2>No volumes in project alice</h2>`,
		`<code>incus storage volume create default data --project alice</code>`, `<a href="/p/alice/volumes" aria-current="page">Volumes</a>`)
	lacks(t, got, "<form", "<table")
	if got := w.get(alice, "/p/alice/volumes/data"); got.code != http.StatusNotFound {
		t.Errorf("volume detail = %d", got.code)
	}
}

// Every page offers a way out of the Access session, the only session there
// is. Found missing on the first real install.
func TestEveryPageCanSignOut(t *testing.T) {
	w := newWorld(t)
	for _, path := range []string{"/p/alice/instances", "/p/alice/volumes", "/p/alice/limits", "/p/alice/activity"} {
		has(t, w.get(alice, path), `<a href="/cdn-cgi/access/logout">Sign out</a>`)
	}
}

func TestFilterIsInTheAddress(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	w.launch(alice, "alice", "db-01", 512<<20)
	got := w.get(alice, "/p/alice/instances?q=WEB")
	has(t, got, `>web-01</a>`, `name="q" value="web"`, `href="/p/alice/instances">Clear filter</a>`)
	lacks(t, got, `>db-01</a>`)
	none := w.get(alice, "/p/alice/instances?q=zzz")
	has(t, none, `<h2>No instances match “zzz”</h2>`, `Clear filter`)
	lacks(t, none, "<table")
	x := w.get(alice, `/p/alice/instances?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E`)
	lacks(t, x, "<script>alert")
	has(t, w.get(alice, "/p/alice/activity?q=db-01"), "db-01")
	lacks(t, w.get(alice, "/p/alice/activity?q=db-01"), `<td>web-01</td>`)
}

func TestUnknownInstanceIsA404InsideTheShell(t *testing.T) {
	w := newWorld(t)
	for _, p := range []string{"/p/alice/instances/ghost", "/p/alice/instances/ghost/config", "/p/alice/instances/Not_Valid", "/p/alice/instances/ghost/snapshots"} {
		got := w.get(alice, p)
		if got.code != http.StatusNotFound {
			t.Errorf("%s = %d", p, got.code)
		}
		has(t, got, `<h1>Not found</h1>`, `class="lx-topbar"`)
	}
	lacks(t, w.get(alice, "/p/alice/instances/Not_Valid"), "Not_Valid")
	path := "/p/alice/instances/ghost"
	if got := w.postRaw(alice, path, url.Values{"csrf": {w.token(alice, "/p/alice/instances/new")}, "do": {"delete"}, "confirm": {"ghost"}}, nil); got.code != http.StatusNotFound {
		t.Errorf("delete of a missing instance = %d", got.code)
	}
}

func TestEngineDownIsExplained(t *testing.T) {
	w := newWorld(t)
	w.d.Close()
	got := w.get(alice, "/p/alice/instances")
	if got.code != http.StatusBadGateway {
		t.Fatalf("list with the engine down = %d", got.code)
	}
	has(t, got, "The console cannot reach the container engine for project alice.", "lx-callout--danger")
	if got := w.get(alice, "/p/alice/volumes"); got.code != 200 {
		t.Errorf("a page that needs no engine = %d", got.code)
	}
}

func TestMissingCertificateDoesNotFallBack(t *testing.T) {
	w := newWorld(t)
	w.writeMap("alice@example.com alice\nbob@example.com bob\ncarol@example.com carol\n")
	before := len(w.d.Calls())
	got := w.get("carol@example.com", "/p/carol/instances")
	if got.code != http.StatusBadGateway {
		t.Fatalf("mapped tenant without a certificate = %d", got.code)
	}
	if n := len(w.d.Calls()) - before; n != 0 {
		t.Errorf("%d engine calls were made without carol's certificate", n)
	}
}

// ---- design system rules, checked on every screen ----

var (
	classRE          = regexp.MustCompile(`class="([^"]*)"`)
	officialSiteLink = `<a href="https://lxc-ui.sleek-inc.app">`
	inlineRE         = regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|<script(?:\s+[^>]*)?>[^<]+|javascript:|https?://`)
)

func TestScreensUseOnlyTheDesignSystem(t *testing.T) {
	w := newWorld(t)
	w.launch(alice, "alice", "web-01", 512<<20)
	w.launch(alice, "alice", "db-01", 512<<20)
	snap := "/p/alice/instances/db-01/snapshots"
	w.post(alice, snap, snap)
	stop := "/p/alice/instances/web-01"
	w.post(alice, stop, stop, "do", "stop")

	css, _ := staticFS.ReadFile("static/bundle.css")
	app, _ := staticFS.ReadFile("static/app.css")
	known := string(css) + string(app)

	pages := map[string]string{ // address -> the page's one h1
		"/p/alice/instances":                  "Instances",
		"/p/alice/instances?q=zzz":            "Instances",
		"/p/alice/instances/new":              "Launch instance",
		"/p/alice/instances/web-01":           "web-01",
		"/p/alice/instances/db-01":            "db-01",
		"/p/alice/instances/db-01/snapshots":  "db-01",
		"/p/alice/instances/web-01/snapshots": "web-01",
		"/p/alice/instances/web-01/config":    "web-01",
		"/p/alice/instances/web-01/activity":  "web-01",
		"/p/alice/volumes":                    "Volumes",
		"/p/alice/activity":                   "Activity",
		"/p/alice/limits":                     "Limits",
		"/p/alice/instances/ghost":            "Not found",
		"/p/bob/instances":                    "Instances", // as bob: the empty list
	}
	for addr, h1 := range pages {
		who := alice
		if strings.HasPrefix(addr, "/p/bob/") {
			who = bob
		}
		got := w.get(who, addr)
		if got.code != 200 && got.code != 404 {
			t.Errorf("%s = %d", addr, got.code)
			continue
		}
		if n := strings.Count(got.body, "<h1"); n != 1 || !strings.Contains(got.body, "<h1>"+h1+"</h1>") {
			t.Errorf("%s: want exactly one h1 reading %q, found %d", addr, h1, n)
		}
		if !strings.Contains(got.body, `<body class="lx">`) {
			t.Errorf("%s: body lacks class lx", addr)
		}
		for _, m := range classRE.FindAllStringSubmatch(got.body, -1) {
			for _, c := range strings.Fields(m[1]) {
				if c != "lx" && !strings.HasPrefix(c, "lx-") {
					t.Errorf("%s: class %q is not an lx- class", addr, c)
				}
				if c != "lx" && !strings.Contains(known, "."+c) {
					t.Errorf("%s: class %q is in no stylesheet", addr, c)
				}
			}
		}
		// The footer's link to the official LXC UI website is the one
		// absolute URL a screen may hold: a link out, never something the
		// page loads.
		if n := strings.Count(got.body, officialSiteLink); n != 1 {
			t.Errorf("%s: want the official website link once, found %d", addr, n)
		}
		if m := inlineRE.FindString(strings.Replace(got.body, officialSiteLink, "", 1)); m != "" {
			t.Errorf("%s: inline style, script, handler or absolute URL found: %q", addr, m)
		}
		if n := strings.Count(got.body, "lx-btn--primary"); n > 2 {
			t.Errorf("%s: %d primary buttons", addr, n)
		}
		if strings.Contains(got.body, "lx-btn--danger") && !strings.Contains(got.body, `class="lx-danger"`) {
			t.Errorf("%s: a danger button outside a danger zone", addr)
		}
		if n := strings.Count(got.body, `class="lx-callout`); n > 1 {
			t.Errorf("%s: %d callouts on one page", addr, n)
		}
		// Breadcrumbs mirror the address, segment for segment.
		path := strings.SplitN(addr, "?", 2)[0]
		segs := strings.Split(strings.TrimPrefix(path, "/p/"), "/")
		crumbs := regexp.MustCompile(`<li(?: aria-current="page")?>(?:<a [^>]*>)?([^<]+)`).FindAllStringSubmatch(
			got.body[strings.Index(got.body, `<ol class="lx-crumbs">`):strings.Index(got.body, `</ol>`)], -1)
		if got.code == 200 {
			if len(crumbs) != len(segs) {
				t.Errorf("%s: %d breadcrumbs for %d address segments", addr, len(crumbs), len(segs))
			} else {
				for i := range segs {
					if crumbs[i][1] != segs[i] {
						t.Errorf("%s: breadcrumb %d is %q, want %q", addr, i, crumbs[i][1], segs[i])
					}
				}
			}
		}
		if strings.Count(got.body, `aria-current="page"`) < 2 {
			t.Errorf("%s: the current nav item or breadcrumb is not marked", addr)
		}
		if strings.Contains(got.body, "!") && strings.Contains(strings.SplitN(got.body, "<main", 2)[1], "!<") {
			t.Errorf("%s: an exclamation mark in the interface", addr)
		}
	}
	// The danger zone is the last block of the Overview tab.
	ov := w.get(alice, "/p/alice/instances/web-01").body
	if tail := ov[strings.LastIndex(ov, "</section>"):]; strings.Contains(tail, "lx-cmd") || strings.Contains(tail, "<form") {
		t.Error("something follows the danger zone on the Overview tab")
	}
}

func TestSecurityHeadersAndStaticFiles(t *testing.T) {
	w := newWorld(t)
	got := w.get(alice, "/p/alice/instances")
	for k, v := range map[string]string{
		"Content-Security-Policy": csp, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
		"Referrer-Policy": "same-origin", "Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8",
	} {
		if got.h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.h.Get(k), v)
		}
	}
	for _, src := range []string{"'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:"} {
		if strings.Contains(csp, src) {
			t.Errorf("CSP contains %s", src)
		}
	}
	for f, ct := range staticTypes {
		got := w.get(alice, "/static/"+f)
		if got.code != 200 || got.h.Get("Content-Type") != ct || len(got.body) == 0 {
			t.Errorf("/static/%s = %d %q", f, got.code, got.h.Get("Content-Type"))
		}
		switch {
		case fontFiles[f]:
			if !strings.Contains(w.get(alice, "/static/tokens.css").body, `url("/static/`+f+`")`) {
				t.Errorf("tokens.css does not load %s", f)
			}
			if got.h.Get("Cache-Control") != "private, max-age=604800" {
				t.Errorf("/static/%s Cache-Control = %q", f, got.h.Get("Cache-Control"))
			}
		case f == "FONTS-LICENSE.txt":
		default:
			if !strings.Contains(w.get(alice, "/p/alice/instances").body, "/static/"+f+"?v=") {
				t.Errorf("the layout does not load %s", f)
			}
		}
	}
	for _, f := range []string{"../server.go", "nope.css", "tokens.json", "app.css/"} {
		if got := w.get(alice, "/static/"+f); got.code == 200 {
			t.Errorf("/static/%s is served", f)
		}
	}
	js, _ := staticFS.ReadFile("static/app.js")
	for _, bad := range []string{"eval(", "innerHTML", "document.write", "http://", "https://", "fetch(", "XMLHttpRequest"} {
		if strings.Contains(string(js), bad) {
			t.Errorf("app.js uses %s", bad)
		}
	}
}

func TestTimesAreRelativeUnderADayAndAbsoluteAfter(t *testing.T) {
	w := newWorld(t)
	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	w.now = base
	for d, want := range map[time.Duration]string{
		10 * time.Second: "just now", time.Minute: "1 minute ago", 12 * time.Minute: "12 minutes ago",
		time.Hour: "1 hour ago", 23 * time.Hour: "23 hours ago", 24 * time.Hour: "2026-11-29", 28 * 24 * time.Hour: "2026-11-02",
	} {
		got := w.s.when(base.Add(-d))
		if got.Text != want {
			t.Errorf("%v ago = %q, want %q", d, got.Text, want)
		}
		if got.Exact == "" || got.ISO == "" {
			t.Errorf("%v ago: no exact timestamp for the title attribute", d)
		}
	}
	if got := w.s.when(time.Time{}); got.Text != "" {
		t.Errorf("zero time = %q", got.Text)
	}
}

func TestCPUPercentNeedsTwoSamples(t *testing.T) {
	w := newWorld(t)
	in := incus.Instance{Name: "web-01", Status: incus.StatusRunning, CPUNanos: 1_000_000_000}
	if got := w.s.cpuPercent("alice", in); got != "" {
		t.Errorf("first sample = %q, want empty", got)
	}
	w.now = w.now.Add(10 * time.Second)
	in.CPUNanos += 310_000_000 // 0.31 s of CPU over 10 s
	if got := w.s.cpuPercent("alice", in); got != "3.1%" {
		t.Errorf("second sample = %q, want 3.1%%", got)
	}
	in.Status = incus.StatusStopped
	if got := w.s.cpuPercent("alice", in); got != "" {
		t.Errorf("stopped = %q", got)
	}
	// The same name in another project is a different instance.
	in.Status = incus.StatusRunning
	if got := w.s.cpuPercent("bob", in); got != "" {
		t.Errorf("bob's first sample = %q", got)
	}
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	w := newWorld(t)
	good := w.s.cfg
	for name, mut := range map[string]func(*Config){
		"no hostname":     func(c *Config) { c.Hostname = "" },
		"hostname is URL": func(c *Config) { c.Hostname = "https://lxc.example.com" },
		"no verifier":     func(c *Config) { c.Verifier = nil },
		"no engine":       func(c *Config) { c.Incus = nil },
		"no audit log":    func(c *Config) { c.Audit = nil },
		"no csrf":         func(c *Config) { c.CSRF = nil },
		"no images":       func(c *Config) { c.Images = nil },
		"no memory":       func(c *Config) { c.MemoryOptions = nil },
	} {
		c := good
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
}

// The console served the way production serves it: on a unix socket.
func TestOverAUnixSocket(t *testing.T) {
	w := newWorld(t)
	sock := filepath.Join(t.TempDir(), "http.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: w.s}
	go srv.Serve(ln)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "http://lxc-ui/p/alice/instances", nil)
	if resp, err := client.Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("no token over the socket: %v %v", resp, err)
	}
	req.Header.Set(identity.Header, w.signer.Token(alice))
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("valid token over the socket: %v %v", resp, err)
	}
	resp.Body.Close()
}
