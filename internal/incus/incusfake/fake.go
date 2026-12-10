// Package incusfake is an in-process stand-in for the Incus daemon, for tests.
//
// It speaks the real wire protocol on a unix socket (the admin path) and on a
// TLS listener that authenticates client certificates against a trust store
// (the tenant path), and it enforces the parts of project policy that lxc-ui
// relies on: project scoping of restricted certificates, the restricted.*
// rules, and limits. Its behaviour follows the Incus documentation, and its
// status codes and messages follow what Incus 6.0.4 answered to the same
// requests in TestLiveIncus: 403 for a certificate outside its projects, 500
// with a message naming the rule for a policy or limit violation. It is not Incus: a test that passes here
// shows that lxc-ui sends the right requests and reacts correctly to the
// answers the documentation promises, and nothing about a real kernel.
//
// Faults switches individual protections off, so tests can prove that the
// verification suite notices when a daemon does not protect tenants.
package incusfake

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/limits"
)

// Faults turns protections off. The zero value is a daemon that behaves as
// documented.
type Faults struct {
	IgnoreProjectScope bool // a restricted certificate reaches every project
	AllowPrivileged    bool // restricted projects accept security.privileged=true
	AllowHostDisk      bool // restricted projects accept disks with a host source
	SharedIDMap        bool // every container gets the same uid range
	HangOperations     bool // operations never finish
	RefuseEverything   bool // every instance creation is refused
	RefuseProjectPut   bool // every PUT of a project config is refused
}

type snapshot struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Stateful  bool      `json:"stateful"`
	Size      int64     `json:"size"`
}

type instance struct {
	name     string
	status   string
	created  time.Time
	config   map[string]string
	devices  map[string]map[string]string
	profiles []string
	snaps    []snapshot
	ip       string
}

type project struct {
	desc      string
	cfg       map[string]string
	profiles  map[string]*incus.Profile
	instances map[string]*instance
	images    []string
}

type op struct {
	code int
	err  string
}

// Daemon is one fake daemon.
type Daemon struct {
	// URL is the HTTPS listener, like https://127.0.0.1:8443.
	URL string
	// Socket is the admin unix socket path.
	Socket string
	// ServerCertPEM is the daemon's self-signed certificate.
	ServerCertPEM []byte
	// Images is the set of aliases the pretend image server has.
	Images map[string]bool
	// ForceDelete advertises and honours DELETE /1.0/projects/x?force=true.
	ForceDelete bool

	mu       sync.Mutex
	faults   Faults
	config   map[string]string
	projects map[string]*project
	certs    map[string]*incus.Certificate
	networks map[string]*incus.Network
	acls     map[string]*incus.NetworkACL
	ops      map[string]*op
	nextOp   int
	nextUID  int
	nextIP   int
	calls    []string

	servers []*http.Server
}

// images is what the fake's image server publishes: each alias the default
// config offers, the older ones tests still use, and every /cloud variant.
func images() map[string]bool {
	m := map[string]bool{}
	for _, a := range []string{"ubuntu/24.04", "ubuntu/26.04", "debian/13", "alpine/3.22", "alpine/3.25", "fedora/45",
		"archlinux", "rockylinux/10", "almalinux/10", "opensuse/16.1"} {
		m[a], m[a+"/cloud"] = true, true
	}
	return m
}

// Start runs a daemon with its socket in dir. Call Close when done.
func Start(dir string) (*Daemon, error) {
	d := &Daemon{
		Images:   images(),
		config:   map[string]string{"core.https_address": "127.0.0.1:8443"},
		projects: map[string]*project{},
		certs:    map[string]*incus.Certificate{},
		networks: map[string]*incus.Network{},
		acls:     map[string]*incus.NetworkACL{},
		ops:      map[string]*op{},
	}
	d.projects["default"] = newProject("Default Incus project", map[string]string{})
	d.networks["incusbr0"] = &incus.Network{Name: "incusbr0", Type: "bridge", Managed: true,
		Config: map[string]string{"ipv4.address": "10.42.0.1/24", "ipv4.nat": "true", "ipv6.address": "none"}}

	certPEM, keyPEM, err := SelfSigned("incus-fake", true)
	if err != nil {
		return nil, err
	}
	d.ServerCertPEM = certPEM
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	d.Socket = filepath.Join(dir, "unix.socket")
	uln, err := net.Listen("unix", d.Socket)
	if err != nil {
		return nil, err
	}
	tln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequestClientCert, // like Incus: ask, then decide per request
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		uln.Close()
		return nil, err
	}
	d.URL = "https://" + tln.Addr().String()
	h := d.handler()
	for _, ln := range []net.Listener{uln, tln} {
		s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		d.servers = append(d.servers, s)
		go s.Serve(ln)
	}
	return d, nil
}

// Close stops the listeners.
func (d *Daemon) Close() {
	for _, s := range d.servers {
		s.Close()
	}
	os.Remove(d.Socket)
}

// SetFaults replaces the fault switches.
func (d *Daemon) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// SetConfig sets a server config key, as an admin would.
func (d *Daemon) SetConfig(key, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.config[key] = value
}

// Calls returns "METHOD path?query" for every request served so far.
func (d *Daemon) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// Admin returns a client on the unix socket.
func (d *Daemon) Admin() *incus.API { return incus.NewUnix(d.Socket) }

// ProjectNames lists the projects that exist.
func (d *Daemon) ProjectNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for n := range d.projects {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// InstanceNames lists a project's instances.
func (d *Daemon) InstanceNames(project string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.projects[project]
	if p == nil {
		return nil
	}
	var out []string
	for n := range p.instances {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// CertNames lists the names in the trust store.
func (d *Daemon) CertNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, c := range d.certs {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

// SetInstanceConfig edits an instance behind the API's back, to stage states
// a correct daemon would never reach.
func (d *Daemon) SetInstanceConfig(project, name, key, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.projects[project]; p != nil && p.instances[name] != nil {
		p.instances[name].config[key] = value
	}
}

// InstanceSpec returns a copy of what an instance was created with: its own
// config and devices, not the profile's.
func (d *Daemon) InstanceSpec(project, name string) (map[string]string, map[string]map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.projects[project]
	if p == nil || p.instances[name] == nil {
		return nil, nil
	}
	in := p.instances[name]
	cfg := map[string]string{}
	for k, v := range in.config {
		cfg[k] = v
	}
	devs := map[string]map[string]string{}
	for n, dev := range in.devices {
		devs[n] = map[string]string{}
		for k, v := range dev {
			devs[n][k] = v
		}
	}
	return cfg, devs
}

// SetProjectConfig edits a project behind the API's back.
func (d *Daemon) SetProjectConfig(project, key, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.projects[project]; p != nil {
		if value == "" {
			delete(p.cfg, key)
		} else {
			p.cfg[key] = value
		}
	}
}

// PatchProjectRaw sends PATCH /1.0/projects/NAME on the admin socket, the
// call lxc-ui no longer makes, so a test can show what it does.
func (d *Daemon) PatchProjectRaw(project string, config map[string]string) error {
	b, err := json.Marshal(map[string]any{"config": config})
	if err != nil {
		return err
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", d.Socket)
	}}}
	req, err := http.NewRequest(http.MethodPatch, "http://incus/1.0/projects/"+project, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PATCH answered %s", resp.Status)
	}
	return nil
}

// SelfSigned makes an ECDSA P-256 certificate, PEM encoded.
func SelfSigned(cn string, server bool) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

func newProject(desc string, cfg map[string]string) *project {
	return &project{desc: desc, cfg: cfg, instances: map[string]*instance{},
		profiles: map[string]*incus.Profile{"default": {Name: "default", Description: "Default Incus profile",
			Config: map[string]string{}, Devices: map[string]map[string]string{}}}}
}

// ---- request plumbing ----

type caller struct {
	admin      bool
	trusted    bool
	restricted bool
	projects   []string
}

func (d *Daemon) who(r *http.Request) caller {
	if r.TLS == nil {
		return caller{admin: true, trusted: true}
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return caller{}
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	c := d.certs[hex.EncodeToString(sum[:])]
	if c == nil {
		return caller{}
	}
	if !c.Restricted {
		return caller{admin: true, trusted: true}
	}
	return caller{trusted: true, restricted: true, projects: c.Projects}
}

func (c caller) mayUse(project string, f Faults) bool {
	if c.admin || (c.trusted && f.IgnoreProjectScope) {
		return true
	}
	for _, p := range c.projects {
		if p == project {
			return true
		}
	}
	return false
}

type apiError struct {
	code int
	msg  string
}

func fail(code int, format string, a ...any) *apiError {
	return &apiError{code, fmt.Sprintf(format, a...)}
}

var (
	errForbidden  = fail(403, "User does not have permission for project")
	errRestricted = fail(403, "Certificate is restricted")
	errUntrusted  = fail(403, "not authorized")
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func sync200(w http.ResponseWriter, meta any) {
	writeJSON(w, 200, map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": meta})
}

func writeErr(w http.ResponseWriter, e *apiError) {
	writeJSON(w, e.code, map[string]any{"type": "error", "error": e.msg, "error_code": e.code, "metadata": map[string]any{}})
}

// async records a finished operation and answers 202, the way the daemon
// answers every state-changing instance call.
func (d *Daemon) async(w http.ResponseWriter, failure string) {
	d.nextOp++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", d.nextOp)
	o := &op{code: 200}
	if failure != "" {
		o.code, o.err = 400, failure
	}
	d.ops[id] = o
	w.Header().Set("Location", "/1.0/operations/"+id)
	writeJSON(w, 202, map[string]any{"type": "async", "status": "Operation created", "status_code": 100,
		"operation": "/1.0/operations/" + id, "metadata": map[string]any{"id": id, "status_code": 103}})
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, c caller) *apiError

func (d *Daemon) handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h handlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.calls = append(d.calls, r.Method+" "+r.URL.RequestURI())
			c := d.who(r)
			if !c.trusted {
				writeErr(w, errUntrusted)
				return
			}
			if e := h(w, r, c); e != nil {
				writeErr(w, e)
			}
		})
	}
	route("GET /1.0", d.getServer)
	route("GET /1.0/projects", d.listProjects)
	route("POST /1.0/projects", d.createProject)
	route("GET /1.0/projects/{name}", d.getProject)
	route("PATCH /1.0/projects/{name}", d.patchProject)
	route("PUT /1.0/projects/{name}", d.putProject)
	route("DELETE /1.0/projects/{name}", d.deleteProject)
	route("GET /1.0/profiles", d.listProfiles)
	route("GET /1.0/profiles/{name}", d.getProfile)
	route("PUT /1.0/profiles/{name}", d.putProfile)
	route("DELETE /1.0/profiles/{name}", d.deleteProfile)
	route("GET /1.0/certificates", d.listCerts)
	route("POST /1.0/certificates", d.addCert)
	route("DELETE /1.0/certificates/{fp}", d.deleteCert)
	route("GET /1.0/networks", d.listNetworks)
	route("POST /1.0/networks", d.createNetwork)
	route("DELETE /1.0/networks/{name}", d.deleteNetwork)
	route("GET /1.0/network-acls/{name}", d.getACL)
	route("POST /1.0/network-acls", d.createACL)
	route("GET /1.0/images", d.listImages)
	route("DELETE /1.0/images/{fp}", d.deleteImage)
	route("GET /1.0/instances", d.listInstances)
	route("POST /1.0/instances", d.createInstance)
	route("GET /1.0/instances/{name}", d.getInstance)
	route("PATCH /1.0/instances/{name}", d.patchInstance)
	route("DELETE /1.0/instances/{name}", d.deleteInstance)
	route("PUT /1.0/instances/{name}/state", d.putState)
	route("POST /1.0/instances/{name}/snapshots", d.createSnapshot)
	route("GET /1.0/operations/{id}/wait", d.waitOp)
	return mux
}

func projectOf(r *http.Request) string {
	if p := r.URL.Query().Get("project"); p != "" {
		return p
	}
	return "default"
}

func decode(r *http.Request, v any) *apiError {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return fail(400, "Invalid request body: %v", err)
	}
	return nil
}

// ---- server, projects, profiles ----

func (d *Daemon) getServer(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	ext := []string{"projects", "project_usage", "instance_create_start"}
	if d.ForceDelete {
		ext = append(ext, "projects_force_delete")
	}
	meta := map[string]any{"api_extensions": ext, "auth": "trusted",
		"environment": map[string]any{"server_version": "6.0.0-fake", "addresses": []string{"127.0.0.1:8443"}}}
	if c.admin {
		meta["config"] = d.config
	} else {
		meta["config"] = map[string]string{}
	}
	sync200(w, meta)
	return nil
}

func (d *Daemon) projectJSON(name string) incus.Project {
	p := d.projects[name]
	return incus.Project{Name: name, Description: p.desc, Config: p.cfg}
}

func (d *Daemon) listProjects(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	out := []incus.Project{}
	for _, n := range sortedKeys(d.projects) {
		if c.mayUse(n, d.faults) {
			out = append(out, d.projectJSON(n))
		}
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) createProject(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	var p incus.Project
	if e := decode(r, &p); e != nil {
		return e
	}
	if p.Name == "" {
		return fail(400, "No name provided")
	}
	if d.projects[p.Name] != nil {
		return fail(409, "Project %q already exists", p.Name)
	}
	if p.Config == nil {
		p.Config = map[string]string{}
	}
	// Incus turns these features on for a new project unless told otherwise.
	for _, f := range []string{"features.images", "features.profiles", "features.storage.volumes", "features.storage.buckets"} {
		if _, ok := p.Config[f]; !ok {
			p.Config[f] = "true"
		}
	}
	d.projects[p.Name] = newProject(p.Description, p.Config)
	w.Header().Set("Location", "/1.0/projects/"+p.Name)
	writeJSON(w, 201, map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": nil})
	return nil
}

func (d *Daemon) getProject(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	name := r.PathValue("name")
	if !c.mayUse(name, d.faults) {
		return errForbidden
	}
	if d.projects[name] == nil {
		return fail(404, "Project not found")
	}
	w.Header().Set("ETag", `"`+d.projectETag(name)+`"`)
	sync200(w, d.projectJSON(name))
	return nil
}

// projectETag hashes what Incus hashes for a project: its description and
// config.
func (d *Daemon) projectETag(name string) string {
	p := d.projects[name]
	b, _ := json.Marshal([]any{p.desc, p.cfg})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// putProject replaces a project's description and config, as Incus does,
// and honours If-Match.
func (d *Daemon) putProject(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	name := r.PathValue("name")
	p := d.projects[name]
	if p == nil {
		return fail(404, "Project not found")
	}
	if d.faults.RefuseProjectPut {
		return fail(400, "Invalid config: refused by the test")
	}
	if m := strings.Trim(r.Header.Get("If-Match"), `"`); m != "" && m != d.projectETag(name) {
		return fail(412, "ETag doesn't match")
	}
	var body struct {
		Description string            `json:"description"`
		Config      map[string]string `json:"config"`
	}
	if e := decode(r, &body); e != nil {
		return e
	}
	if body.Config == nil {
		body.Config = map[string]string{}
	}
	p.desc, p.cfg = body.Description, body.Config
	sync200(w, nil)
	return nil
}

// patchProject behaves as Incus 6.0.5 does, not as its documentation says:
// the handler merges the old keys into a map it then discards, so the config
// sent replaces the whole config. lxc-ui must never PATCH a project; this
// keeps a test failing if it does.
func (d *Daemon) patchProject(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	name := r.PathValue("name")
	p := d.projects[name]
	if p == nil {
		return fail(404, "Project not found")
	}
	var body struct {
		Config map[string]string `json:"config"`
	}
	if e := decode(r, &body); e != nil {
		return e
	}
	if body.Config != nil {
		p.cfg = body.Config
	}
	sync200(w, nil)
	return nil
}

func (d *Daemon) deleteProject(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	name := r.PathValue("name")
	p := d.projects[name]
	if p == nil {
		return fail(404, "Project not found")
	}
	if name == "default" {
		return fail(403, "The \"default\" project cannot be deleted")
	}
	force := d.ForceDelete && r.URL.Query().Get("force") == "true"
	if !force && (len(p.instances) > 0 || len(p.images) > 0 || len(p.profiles) > 1) {
		return fail(400, "Only empty projects can be removed.")
	}
	delete(d.projects, name)
	sync200(w, nil)
	return nil
}

func (d *Daemon) scoped(r *http.Request, c caller) (*project, string, *apiError) {
	name := projectOf(r)
	if !c.mayUse(name, d.faults) {
		return nil, name, errForbidden
	}
	p := d.projects[name]
	if p == nil {
		return nil, name, fail(404, "Project not found")
	}
	return p, name, nil
}

func (d *Daemon) listProfiles(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	out := []*incus.Profile{}
	for _, n := range sortedKeys(p.profiles) {
		out = append(out, p.profiles[n])
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) getProfile(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	pr := p.profiles[r.PathValue("name")]
	if pr == nil {
		return fail(404, "Profile not found")
	}
	sync200(w, pr)
	return nil
}

func (d *Daemon) putProfile(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, pname, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	name := r.PathValue("name")
	if p.profiles[name] == nil {
		return fail(404, "Profile not found")
	}
	var body incus.Profile
	if e := decode(r, &body); e != nil {
		return e
	}
	if body.Config == nil {
		body.Config = map[string]string{}
	}
	if body.Devices == nil {
		body.Devices = map[string]map[string]string{}
	}
	if e := d.checkPolicy(pname, body.Config, body.Devices, false); e != nil {
		return fail(e.code, "Failed checking if profile update allowed: %s", e.msg)
	}
	body.Name = name
	p.profiles[name] = &body
	sync200(w, nil)
	return nil
}

func (d *Daemon) deleteProfile(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	name := r.PathValue("name")
	if name == "default" {
		return fail(403, "The \"default\" profile cannot be deleted")
	}
	if p.profiles[name] == nil {
		return fail(404, "Profile not found")
	}
	delete(p.profiles, name)
	sync200(w, nil)
	return nil
}

// ---- trust store ----

func (d *Daemon) listCerts(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	out := []*incus.Certificate{}
	for _, fp := range sortedKeys(d.certs) {
		out = append(out, d.certs[fp])
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) addCert(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	var body incus.Certificate
	if e := decode(r, &body); e != nil {
		return e
	}
	// Incus 6.0.0 accepts only base64 of the DER, so the fake does too.
	der, err := base64.StdEncoding.DecodeString(body.Certificate)
	if err != nil {
		return fail(400, "Invalid certificate material")
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return fail(400, "Invalid certificate material")
	}
	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])
	if d.certs[fp] != nil {
		return fail(409, "Certificate already in trust store")
	}
	body.Fingerprint = fp
	body.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	d.certs[fp] = &body
	sync200(w, nil)
	return nil
}

func (d *Daemon) deleteCert(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	fp := r.PathValue("fp")
	if d.certs[fp] == nil {
		return fail(404, "Certificate not found")
	}
	delete(d.certs, fp)
	sync200(w, nil)
	return nil
}

// ---- networks ----

func (d *Daemon) networkUsers(name string) []string {
	var used []string
	for _, pn := range sortedKeys(d.projects) {
		for _, prn := range sortedKeys(d.projects[pn].profiles) {
			for _, dev := range d.projects[pn].profiles[prn].Devices {
				if dev["type"] == "nic" && dev["network"] == name {
					used = append(used, "/1.0/profiles/"+prn+"?project="+pn)
				}
			}
		}
		for _, in := range sortedKeys(d.projects[pn].instances) {
			for _, dev := range d.projects[pn].instances[in].devices {
				if dev["type"] == "nic" && dev["network"] == name {
					used = append(used, "/1.0/instances/"+in+"?project="+pn)
				}
			}
		}
	}
	return used
}

func (d *Daemon) listNetworks(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	out := []incus.Network{}
	for _, n := range sortedKeys(d.networks) {
		nw := *d.networks[n]
		nw.UsedBy = d.networkUsers(n)
		out = append(out, nw)
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) createNetwork(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	var n incus.Network
	if e := decode(r, &n); e != nil {
		return e
	}
	if len(n.Name) < 2 || len(n.Name) > 15 {
		return fail(400, "Invalid network name %q: must be 2 to 15 characters", n.Name)
	}
	if d.networks[n.Name] != nil {
		return fail(409, "The network already exists")
	}
	for _, acl := range strings.Split(n.Config["security.acls"], ",") {
		if acl != "" && d.acls[acl] == nil {
			return fail(400, "Network ACL %q does not exist", acl)
		}
	}
	n.Managed = true
	if n.Config == nil {
		n.Config = map[string]string{}
	}
	d.networks[n.Name] = &n
	writeJSON(w, 201, map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": nil})
	return nil
}

func (d *Daemon) deleteNetwork(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	name := r.PathValue("name")
	if d.networks[name] == nil {
		return fail(404, "Network not found")
	}
	if len(d.networkUsers(name)) > 0 {
		return fail(400, "The network is currently in use")
	}
	delete(d.networks, name)
	sync200(w, nil)
	return nil
}

func (d *Daemon) getACL(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	acl := d.acls[r.PathValue("name")]
	if acl == nil {
		return fail(404, "Network ACL not found")
	}
	sync200(w, acl)
	return nil
}

func (d *Daemon) createACL(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if !c.admin {
		return errRestricted
	}
	var acl incus.NetworkACL
	if e := decode(r, &acl); e != nil {
		return e
	}
	if d.acls[acl.Name] != nil {
		return fail(409, "The network ACL already exists")
	}
	d.acls[acl.Name] = &acl
	writeJSON(w, 201, map[string]any{"type": "sync", "status": "Success", "status_code": 200, "metadata": nil})
	return nil
}

// ---- images ----

func (d *Daemon) listImages(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	out := []map[string]string{}
	if p, _, e := d.scoped(r, c); e == nil {
		for _, fp := range p.images {
			out = append(out, map[string]string{"fingerprint": fp})
		}
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) deleteImage(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	fp := r.PathValue("fp")
	for i, have := range p.images {
		if have == fp {
			p.images = append(p.images[:i], p.images[i+1:]...)
			d.async(w, "")
			return nil
		}
	}
	return fail(404, "Image not found")
}

// ---- instances ----

func truthy(s string) bool { return s == "true" || s == "1" || s == "yes" || s == "on" }

func (d *Daemon) expand(p *project, in *instance) (map[string]string, map[string]map[string]string) {
	cfg, devs := map[string]string{}, map[string]map[string]string{}
	for _, prn := range in.profiles {
		if pr := p.profiles[prn]; pr != nil {
			for k, v := range pr.Config {
				cfg[k] = v
			}
			for k, v := range pr.Devices {
				devs[k] = v
			}
		}
	}
	for k, v := range in.config {
		cfg[k] = v
	}
	for k, v := range in.devices {
		devs[k] = v
	}
	return cfg, devs
}

// checkPolicy applies the restricted.* rules of a project to a set of
// expanded config and devices.
func (d *Daemon) checkPolicy(pname string, cfg map[string]string, devs map[string]map[string]string, isInstance bool) *apiError {
	pc := d.projects[pname].cfg
	if !truthy(pc["restricted"]) {
		return nil
	}
	get := func(key, def string) string {
		if v := pc[key]; v != "" {
			return v
		}
		return def
	}
	privilege := get("restricted.containers.privilege", "unprivileged")
	if truthy(cfg["security.privileged"]) && privilege != "allow" && !d.faults.AllowPrivileged {
		return fail(500, `Invalid value "true" for config "security.privileged" of project %q: Privileged containers are forbidden`, pname)
	}
	if isInstance && privilege == "isolated" && !truthy(cfg["security.idmap.isolated"]) && !d.faults.AllowPrivileged {
		return fail(500, `Non-isolated containers are forbidden of project %q ("security.idmap.isolated" must be set to "true")`, pname)
	}
	if truthy(cfg["security.nesting"]) && get("restricted.containers.nesting", "block") != "allow" {
		return fail(500, `Invalid value "true" for config "security.nesting" of project %q: Container nesting is forbidden`, pname)
	}
	if get("restricted.containers.lowlevel", "block") != "allow" {
		for k := range cfg {
			if strings.HasPrefix(k, "raw.") || k == "security.devlxc.images" || k == "security.syscalls.allow" {
				return fail(500, "Use of low-level config %q of project %q is forbidden", k, pname)
			}
		}
	}
	for name, dev := range devs {
		switch dev["type"] {
		case "disk":
			mode := get("restricted.devices.disk", "managed")
			if mode == "block" || (mode == "managed" && dev["pool"] == "" && !d.faults.AllowHostDisk) {
				return fail(500, "Invalid device %q of project %q: Attaching disks not backed by a pool is forbidden", name, pname)
			}
		case "nic":
			mode := get("restricted.devices.nic", "managed")
			if mode == "block" || (mode == "managed" && dev["network"] == "") {
				return fail(500, "Invalid device %q of project %q: Only managed network devices are allowed", name, pname)
			}
			if allowed := pc["restricted.networks.access"]; allowed != "" && mode != "allow" {
				ok := false
				for _, n := range strings.Split(allowed, ",") {
					ok = ok || strings.TrimSpace(n) == dev["network"]
				}
				if !ok {
					return fail(500, "Invalid device %q of project %q: Network not allowed in project", name, pname)
				}
			}
			if d.networks[dev["network"]] == nil {
				return fail(400, "Network %q does not exist", dev["network"])
			}
		default:
			return fail(500, "Invalid device %q of project %q: Devices of type %q are forbidden", name, pname, dev["type"])
		}
	}
	return nil
}

func (d *Daemon) checkLimits(p *project, adding *instance) *apiError {
	lim, err := limits.FromProjectConfig(p.cfg)
	if err != nil {
		return fail(500, "%v", err)
	}
	count, memory := 0, int64(0)
	all := []*instance{}
	for _, in := range p.instances {
		all = append(all, in)
	}
	if adding != nil {
		all = append(all, adding)
	}
	for _, in := range all {
		count++
		cfg, _ := d.expand(p, in)
		if lim.MemoryBytes != limits.Unlimited {
			v := cfg["limits.memory"]
			if v == "" {
				return fail(500, "Failed getting usage of project entities: Instance %q in project has no \"limits.memory\" config, either directly or via a profile", in.name)
			}
			b, err := limits.ParseSize(v)
			if err != nil {
				return fail(400, "Invalid limits.memory %q", v)
			}
			memory += b
		}
	}
	if lim.Instances != limits.Unlimited && count > lim.Instances {
		return fail(500, "Reached maximum number of instances of type \"container\" in project")
	}
	if lim.MemoryBytes != limits.Unlimited && memory > lim.MemoryBytes {
		return fail(500, "Reached maximum aggregate value %q for \"limits.memory\" in project", p.cfg["limits.memory"])
	}
	return nil
}

func (d *Daemon) start(p *project, in *instance) {
	in.status = incus.StatusRunning
	if in.config["volatile.idmap.base"] == "" {
		cfg, _ := d.expand(p, in)
		base := 1000000
		if truthy(cfg["security.idmap.isolated"]) && !d.faults.SharedIDMap {
			base = 1000000 + 65536*d.nextUID
			d.nextUID++
		}
		in.config["volatile.idmap.base"] = strconv.Itoa(base)
		in.config["volatile.idmap.next"] = fmt.Sprintf(
			`[{"Isuid":true,"Isgid":false,"Hostid":%d,"Nsid":0,"Maprange":65536},{"Isuid":false,"Isgid":true,"Hostid":%d,"Nsid":0,"Maprange":65536}]`, base, base)
	}
	if in.ip == "" {
		d.nextIP++
		in.ip = fmt.Sprintf("10.42.0.%d", 16+d.nextIP)
		// A fixed address from cloud-init is the one the instance shows.
		if a := in.config["user.lxcui.lan.address"]; a != "" {
			in.ip = a
		}
	}
}

func (d *Daemon) instanceJSON(p *project, pname string, in *instance) map[string]any {
	cfg, devs := d.expand(p, in)
	m := map[string]any{
		"name": in.name, "status": in.status, "type": "container", "project": pname, "created_at": in.created,
		"config": in.config, "expanded_config": cfg, "devices": in.devices, "expanded_devices": devs,
		"profiles": in.profiles, "snapshots": in.snaps,
	}
	codes := map[string]int{incus.StatusRunning: 103, incus.StatusStopped: 102, incus.StatusFrozen: 110, incus.StatusError: 112}
	m["status_code"] = codes[in.status]
	state := map[string]any{"status": in.status, "status_code": codes[in.status],
		"memory": map[string]any{"usage": 0}, "cpu": map[string]any{"usage": 0}, "network": nil}
	if in.status == incus.StatusRunning {
		state["memory"] = map[string]any{"usage": 38 << 20}
		state["cpu"] = map[string]any{"usage": 1_500_000_000}
		state["network"] = map[string]any{
			"lo": map[string]any{"addresses": []map[string]string{{"family": "inet", "address": "127.0.0.1", "scope": "local"}}},
			"eth0": map[string]any{"addresses": []map[string]string{
				{"family": "inet", "address": in.ip, "netmask": "24", "scope": "global"},
				{"family": "inet6", "address": "fe80::216:3eff:fe00:1", "netmask": "64", "scope": "link"}}},
		}
	}
	m["state"] = state
	return m
}

func (d *Daemon) listInstances(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	q := r.URL.Query()
	out := []map[string]any{}
	if q.Get("all-projects") == "true" {
		if !c.admin && !d.faults.IgnoreProjectScope {
			return errRestricted
		}
		for _, pn := range sortedKeys(d.projects) {
			for _, n := range sortedKeys(d.projects[pn].instances) {
				out = append(out, d.instanceJSON(d.projects[pn], pn, d.projects[pn].instances[n]))
			}
		}
		sync200(w, out)
		return nil
	}
	p, pn, e := d.scoped(r, c)
	if e == errForbidden {
		// Incus 6.0.4 answers a list in a project the certificate may not
		// use with this error. Later versions may answer with an empty list;
		// lxc-ui accepts either.
		return fail(500, "User does not have permissions for project %q", pn)
	}
	if e != nil {
		return e
	}
	for _, n := range sortedKeys(p.instances) {
		out = append(out, d.instanceJSON(p, pn, p.instances[n]))
	}
	sync200(w, out)
	return nil
}

func (d *Daemon) createInstance(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, pname, e := d.scoped(r, c)
	if e != nil {
		return e
	}
	var body incus.InstancePost
	if e := decode(r, &body); e != nil {
		return e
	}
	if d.faults.RefuseEverything {
		return fail(500, "the fake refuses everything")
	}
	if body.Name == "" {
		return fail(400, "No name provided")
	}
	if p.instances[body.Name] != nil {
		return fail(409, "Instance %q already exists", body.Name)
	}
	in := &instance{name: body.Name, status: incus.StatusStopped, created: time.Now().UTC().Truncate(time.Second),
		config: body.Config, devices: body.Devices, profiles: body.Profiles}
	if in.config == nil {
		in.config = map[string]string{}
	}
	if in.devices == nil {
		in.devices = map[string]map[string]string{}
	}
	if in.profiles == nil {
		in.profiles = []string{"default"}
	}
	for _, prn := range in.profiles {
		if p.profiles[prn] == nil {
			return fail(400, "Requested profile %q doesn't exist", prn)
		}
	}
	cfg, devs := d.expand(p, in)
	if e := d.checkPolicy(pname, cfg, devs, true); e != nil {
		return fail(e.code, "Failed checking if instance creation allowed: %s", e.msg)
	}
	if e := d.checkLimits(p, in); e != nil {
		return e
	}
	switch body.Source.Type {
	case "none":
	case "image":
		if body.Source.Server != incus.ImageServer || body.Source.Protocol != incus.ImageProtocol {
			return fail(400, "the fake only knows the image server %s", incus.ImageServer)
		}
		if !d.Images[body.Source.Alias] {
			// The real daemon discovers this inside the operation.
			d.async(w, fmt.Sprintf("Failed getting remote image info: Failed getting image: The requested image couldn't be found for fingerprint %q", body.Source.Alias))
			return nil
		}
		fp := hex.EncodeToString([]byte(body.Source.Alias))
		if !contains(p.images, fp) {
			p.images = append(p.images, fp)
		}
		in.config["image.description"] = body.Source.Alias + " (fake)"
	default:
		return fail(400, "Unknown source type %q", body.Source.Type)
	}
	p.instances[in.name] = in
	if body.Start {
		d.start(p, in)
	}
	d.async(w, "")
	return nil
}

func (d *Daemon) findInstance(r *http.Request, c caller) (*project, string, *instance, *apiError) {
	p, pname, e := d.scoped(r, c)
	if e != nil {
		return nil, "", nil, e
	}
	in := p.instances[r.PathValue("name")]
	if in == nil {
		return nil, "", nil, fail(404, "Instance not found")
	}
	return p, pname, in, nil
}

func (d *Daemon) getInstance(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, pname, in, e := d.findInstance(r, c)
	if e != nil {
		return e
	}
	sync200(w, d.instanceJSON(p, pname, in))
	return nil
}

func (d *Daemon) patchInstance(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, pname, in, e := d.findInstance(r, c)
	if e != nil {
		return e
	}
	var body struct {
		Config  map[string]string            `json:"config"`
		Devices map[string]map[string]string `json:"devices"`
	}
	if e := decode(r, &body); e != nil {
		return e
	}
	trial := &instance{name: in.name, profiles: in.profiles, config: map[string]string{}, devices: map[string]map[string]string{}}
	for k, v := range in.config {
		trial.config[k] = v
	}
	for k, v := range in.devices {
		trial.devices[k] = v
	}
	for k, v := range body.Config {
		trial.config[k] = v
	}
	for k, v := range body.Devices {
		trial.devices[k] = v
	}
	cfg, devs := d.expand(p, trial)
	if e := d.checkPolicy(pname, cfg, devs, true); e != nil {
		return e
	}
	in.config, in.devices = trial.config, trial.devices
	sync200(w, nil)
	return nil
}

func (d *Daemon) deleteInstance(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, in, e := d.findInstance(r, c)
	if e != nil {
		return e
	}
	if in.status != incus.StatusStopped {
		return fail(400, "Instance is running")
	}
	delete(p.instances, in.name)
	d.async(w, "")
	return nil
}

func (d *Daemon) putState(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, _, in, e := d.findInstance(r, c)
	if e != nil {
		return e
	}
	var body struct {
		Action string `json:"action"`
	}
	if e := decode(r, &body); e != nil {
		return e
	}
	switch body.Action {
	case "start":
		if in.status == incus.StatusRunning {
			d.async(w, "The instance is already running")
			return nil
		}
		d.start(p, in)
	case "stop":
		if in.status == incus.StatusStopped {
			d.async(w, "The instance is already stopped")
			return nil
		}
		in.status = incus.StatusStopped
	case "restart":
		d.start(p, in)
	default:
		return fail(400, "Unknown action %q", body.Action)
	}
	d.async(w, "")
	return nil
}

func (d *Daemon) createSnapshot(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	p, pname, in, e := d.findInstance(r, c)
	if e != nil {
		return e
	}
	pc := p.cfg
	if truthy(pc["restricted"]) && pc["restricted.snapshots"] != "allow" {
		return fail(403, "Project %q doesn't allow for snapshot creation", pname)
	}
	var body struct {
		Name string `json:"name"`
	}
	if e := decode(r, &body); e != nil {
		return e
	}
	if body.Name == "" {
		body.Name = fmt.Sprintf("snap%d", len(in.snaps))
	}
	for _, s := range in.snaps {
		if s.Name == body.Name {
			return fail(409, "Snapshot %q already exists", body.Name)
		}
	}
	in.snaps = append(in.snaps, snapshot{Name: body.Name, CreatedAt: time.Now().UTC().Truncate(time.Second), Size: 12 << 20})
	d.async(w, "")
	return nil
}

func (d *Daemon) waitOp(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	o := d.ops[r.PathValue("id")]
	if o == nil {
		return fail(404, "Operation not found")
	}
	if d.faults.HangOperations {
		d.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		d.mu.Lock()
		sync200(w, map[string]any{"id": r.PathValue("id"), "status": "Running", "status_code": 103, "err": ""})
		return nil
	}
	status := "Success"
	if o.code != 200 {
		status = "Failure"
	}
	sync200(w, map[string]any{"id": r.PathValue("id"), "status": status, "status_code": o.code, "err": o.err})
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
