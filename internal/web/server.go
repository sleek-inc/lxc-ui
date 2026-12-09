// Package web is the tenant console: server-rendered pages over the Incus
// API, built from the LXC UI design system.
//
// Every request is verified before anything else happens to it. The router
// only accepts handlers that take an identity.Identity, and the only code
// that can produce one is identity.Verifier.Verify. The project a handler
// works in comes from that identity. The project segment of the URL is
// compared with it and never used for anything else.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/csrf"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/incus"
)

//go:embed static/tokens.css static/bundle.css static/app.css static/app.js
//go:embed static/Inter-latin.woff2 static/JetBrainsMono-latin.woff2 static/FONTS-LICENSE.txt
var staticFS embed.FS

//go:embed templates/*.html
var templateFS embed.FS

const (
	maxForm = 16 << 10
	// csp allows this origin's own files and nothing else: no inline script
	// or style, no third-party request of any kind.
	csp = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
		"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	forbiddenBody = "403 Forbidden\n\nThis console did not accept your sign-in. " +
		"If you expected access, ask the operator of this machine to add your email as a tenant.\n" +
		"To sign in with another email, sign out at /cdn-cgi/access/logout on this hostname.\n"

	// postRefused is shown to a signed-in person whose change failed
	// checkPost. The precise reason goes to the log only.
	postRefused = "Nothing was changed. The console could not confirm that this form was sent from its own page, " +
		"so it refused the change. This happens when a page has been open for more than 12 hours, or when a browser " +
		"setting or extension hides where a form was sent from. Reload the page and try again. If it keeps happening, " +
		"ask your operator: the console's log names the reason."
)

// Config is everything the console needs. All fields but Now and Log are
// required.
type Config struct {
	// Hostname is the public name the console is served on, such as
	// lxc.example.com. A form post from any other origin is refused.
	Hostname string
	// Images is the operator's list of image aliases a tenant may launch.
	Images []string
	// MemoryOptions are the memory limits the launch form offers, in bytes.
	MemoryOptions []int64

	Verifier *identity.Verifier
	Incus    incus.Connector
	Audit    *audit.Log
	CSRF     *csrf.Protector

	Now func() time.Time
	Log *log.Logger
}

// Server is the console's http.Handler.
type Server struct {
	cfg   Config
	mux   *http.ServeMux
	pages map[string]*template.Template
	asset string // short hash of the static files, for cache busting

	cpuMu sync.Mutex
	cpu   map[string]cpuSample
}

// authed is the only kind of handler the router accepts.
type authed func(w http.ResponseWriter, r *http.Request, id identity.Identity)

// scoped is a handler below /p/{project}/. It receives the tenant client for
// the identity's project.
type scoped func(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant)

type ctxKey struct{}

// New builds the console.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Hostname == "" || strings.ContainsAny(cfg.Hostname, "/: "):
		return nil, errors.New("web: hostname is required, without scheme or port")
	case cfg.Verifier == nil || cfg.Incus == nil || cfg.Audit == nil || cfg.CSRF == nil:
		return nil, errors.New("web: verifier, incus connector, audit log and csrf protector are required")
	case len(cfg.Images) == 0 || len(cfg.MemoryOptions) == 0:
		return nil, errors.New("web: at least one image and one memory option are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), cpu: map[string]cpuSample{}}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	sum := sha256.New()
	for _, f := range []string{"tokens.css", "bundle.css", "app.css", "app.js"} {
		b, err := staticFS.ReadFile("static/" + f)
		if err != nil {
			return nil, err
		}
		sum.Write(b)
	}
	s.asset = hex.EncodeToString(sum.Sum(nil))[:12]
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	s.handle("GET /{$}", s.home)
	s.handle("GET /static/{file}", s.static)
	s.project("GET /p/{project}/instances", s.instances)
	s.project("GET /p/{project}/instances/new", s.launchForm)
	s.project("POST /p/{project}/instances/new", s.launch)
	s.project("GET /p/{project}/instances/{name}", s.overview)
	s.project("POST /p/{project}/instances/{name}", s.act)
	s.project("GET /p/{project}/instances/{name}/snapshots", s.snapshots)
	s.project("POST /p/{project}/instances/{name}/snapshots", s.snapshot)
	s.project("GET /p/{project}/instances/{name}/config", s.config)
	s.project("GET /p/{project}/instances/{name}/activity", s.instanceActivity)
	s.project("GET /p/{project}/volumes", s.volumes)
	s.project("GET /p/{project}/volumes/{name}", s.volume)
	s.project("GET /p/{project}/activity", s.activity)
	s.project("GET /p/{project}/limits", s.limits)
}

// handle registers a handler. There is no other way to add a route, and the
// handler it registers refuses to run without the identity ServeHTTP verified.
func (s *Server) handle(pattern string, h authed) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		id, ok := r.Context().Value(ctxKey{}).(identity.Identity)
		if !ok || id.Email() == "" || id.Project() == "" {
			s.forbid(w, r, errors.New("handler reached without an identity"))
			return
		}
		h(w, r, id)
	})
}

// project registers a handler below /p/{project}/.
func (s *Server) project(pattern string, h scoped) {
	s.handle(pattern, func(w http.ResponseWriter, r *http.Request, id identity.Identity) {
		// The URL names a project only so that addresses can be shared. It
		// must be the caller's own; anything else is refused the same way as
		// a missing login, whether or not that project exists.
		if r.PathValue("project") != id.Project() {
			s.forbid(w, r, fmt.Errorf("%s asked for project %q", id.Email(), r.PathValue("project")))
			return
		}
		t, err := s.cfg.Incus.Tenant(id.Project())
		if err != nil || t.Project() != id.Project() {
			s.cfg.Log.Printf("no engine client for project %s: %v", id.Project(), err)
			s.fail(w, r, id, http.StatusBadGateway, "Engine", engineDown(id.Project()))
			return
		}
		h(w, r, id, t)
	})
}

func engineDown(project string) string {
	return "The console cannot reach the container engine for project " + project +
		". Nothing was changed. Try again, and if it keeps failing ask your operator to run lxc-uictl verify."
}

// ServeHTTP verifies the request, then routes it. Nothing is routed, and no
// 404 is given, before the Access token has been checked.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// same-origin, not no-referrer: under no-referrer browsers send
	// "Origin: null" with every form post, and checkPost needs the real
	// origin. Nothing is sent to any other site either way.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")

	id, err := s.cfg.Verifier.Verify(r)
	if err != nil {
		s.forbid(w, r, err)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if err := s.checkPost(r, id); err != nil {
			s.refusePost(w, r, id, err)
			return
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	defer func() {
		if p := recover(); p != nil {
			s.cfg.Log.Printf("panic serving %s %s: %v", r.Method, r.URL.Path, p)
			http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		}
	}()
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
}

// checkPost guards every state change: the browser must say the request
// comes from this origin, and the form must carry a token issued to this
// identity.
func (s *Server) checkPost(r *http.Request, id identity.Identity) error {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" {
		return fmt.Errorf("post with Sec-Fetch-Site %q", site)
	}
	switch o := r.Header.Get("Origin"); {
	case o == "", o == "https://"+s.cfg.Hostname:
	case o == "null" && site == "same-origin":
		// A browser still sends "null" for its own page's form when a
		// setting or an extension imposes a stricter referrer policy than
		// ours. No page can set Sec-Fetch-Site, and every opaque origin
		// (a sandboxed frame, a data: URL) is cross-site to it, so
		// same-origin here really is this console's own page.
	default:
		return fmt.Errorf("post from origin %q", o)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return fmt.Errorf("post with content type %q", ct)
	}
	r.Body = http.MaxBytesReader(nil, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("unreadable form: %v", err)
	}
	// PostForm only: a token in the query string is never accepted.
	if !s.cfg.CSRF.Valid(id.Email(), id.Project(), r.PostForm.Get(csrf.Field)) {
		return errors.New("missing or invalid form token")
	}
	return nil
}

// forbid answers 403 with one fixed body, whatever the reason. The reason
// goes to the log only.
func (s *Server) forbid(w http.ResponseWriter, r *http.Request, why error) {
	s.cfg.Log.Printf("403 %s %s: %v", r.Method, r.URL.Path, why)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method != http.MethodHead {
		w.Write([]byte(forbiddenBody))
	}
}

// refusePost answers a post that failed checkPost. The sign-in was already
// verified, so unlike forbid it may say that the change, not the person, was
// refused, inside the console's own shell.
func (s *Server) refusePost(w http.ResponseWriter, r *http.Request, id identity.Identity, why error) {
	s.cfg.Log.Printf("403 %s %s: %s: %v", r.Method, r.URL.Path, id.Email(), why)
	p := messagePage{page: s.page(id, "", "Change refused", crumb{Label: "change refused"}), Heading: "Change refused"}
	p.Notice = &notice{"danger", postRefused}
	s.render(w, r, http.StatusForbidden, "message", p)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	http.Redirect(w, r, "/p/"+id.Project()+"/instances", http.StatusSeeOther)
}

var staticTypes = map[string]string{
	"tokens.css": "text/css; charset=utf-8", "bundle.css": "text/css; charset=utf-8",
	"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
	"Inter-latin.woff2": "font/woff2", "JetBrainsMono-latin.woff2": "font/woff2",
	"FONTS-LICENSE.txt": "text/plain; charset=utf-8",
}

// fontFiles are loaded by tokens.css's @font-face rules, whose URLs carry no
// version, so they are cached for a week rather than forever.
var fontFiles = map[string]bool{"Inter-latin.woff2": true, "JetBrainsMono-latin.woff2": true}

func (s *Server) static(w http.ResponseWriter, r *http.Request, _ identity.Identity) {
	name := r.PathValue("file")
	ct, ok := staticTypes[name]
	if !ok {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	b, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", ct)
	if r.URL.Query().Get("v") == s.asset {
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	} else if fontFiles[name] {
		w.Header().Set("Cache-Control", "private, max-age=604800")
	}
	w.Write(b)
}

func (s *Server) loadTemplates() error {
	funcs := template.FuncMap{"lower": strings.ToLower}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html")
	if err != nil {
		return err
	}
	entries, err := fs.ReadDir(templateFS, "templates")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	for _, e := range entries {
		name := e.Name()
		if name == "layout.html" || name == "partials.html" {
			continue
		}
		t, err := template.Must(base.Clone()).ParseFS(templateFS, "templates/"+name)
		if err != nil {
			return err
		}
		s.pages[strings.TrimSuffix(name, ".html")] = t
	}
	return nil
}

// render writes one page. The template is executed into a buffer first so
// that a template error never leaves half a page behind.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	t := s.pages[name]
	if t == nil {
		s.cfg.Log.Printf("no template %q", name)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		return
	}
	var buf strings.Builder
	if err := t.ExecuteTemplate(&buf, "layout.html", data); err != nil {
		s.cfg.Log.Printf("template %s: %v", name, err)
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write([]byte(buf.String()))
	}
}
