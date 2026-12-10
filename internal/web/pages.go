package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/limits"
	"github.com/sleek-inc/lxc-ui/internal/names"
)

const (
	readTimeout   = 20 * time.Second
	changeTimeout = 60 * time.Second
	launchTimeout = 90 * time.Second
	maxActivity   = 200
)

// ---- shared pieces ----

type messagePage struct {
	page
	Heading, EmptyTitle, EmptyText string
}

// fail renders a page that only carries a message.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, id identity.Identity, status int, section, text string) {
	p := messagePage{page: s.page(id, section, section, crumb{Label: strings.ToLower(section)}), Heading: section}
	p.Notice = &notice{"danger", text}
	s.render(w, r, status, "message", p)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request, id identity.Identity, section, kind, name string) {
	p := messagePage{page: s.page(id, section, "Not found", crumb{Label: strings.ToLower(section), Href: "/p/" + id.Project() + "/" + strings.ToLower(section)}, crumb{Label: "not found"}),
		Heading:    "Not found",
		EmptyTitle: fmt.Sprintf("No %s named %s in project %s", kind, name, id.Project()),
		EmptyText:  "It may have been deleted, or the address may be mistyped. Names use lowercase letters, digits and hyphens."}
	s.render(w, r, http.StatusNotFound, "message", p)
}

// engineError answers for a failed read from the engine.
func (s *Server) engineError(w http.ResponseWriter, r *http.Request, id identity.Identity, section string, err error) {
	s.cfg.Log.Printf("engine error for %s in %s: %v", id.Email(), id.Project(), err)
	s.fail(w, r, id, http.StatusBadGateway, section, engineDown(id.Project()))
}

// refusal words an engine refusal for the page.
func refusal(what string, err error) string {
	var e *incus.Error
	msg := "the engine refused the request"
	if errors.As(err, &e) && e.Message != "" {
		msg = strings.TrimRight(e.Message, ". ")
		if len(msg) > 300 {
			msg = msg[:300]
		}
	}
	return what + ": " + msg + ". Nothing else was changed."
}

func (s *Server) record(id identity.Identity, action, instance, detail string, err error) {
	e := audit.Entry{Time: s.cfg.Now(), Email: id.Email(), Project: id.Project(), Action: action, Instance: instance, Detail: detail, OK: err == nil}
	if err != nil {
		e.Error = err.Error()
		if len(e.Error) > 300 {
			e.Error = e.Error[:300]
		}
	}
	if werr := s.cfg.Audit.Record(e); werr != nil {
		s.cfg.Log.Printf("audit log write failed: %v", werr)
	}
}

func redirect(w http.ResponseWriter, r *http.Request, path string, kv ...string) {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// ---- instances list ----

type instancesPage struct {
	page
	Count, Query, Noun, Self, Command string
	CanLaunch                         bool
	Rows                              []instanceRow
}

func (s *Server) instances(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	list, err := t.Instances(ctx)
	if err != nil {
		s.engineError(w, r, id, "Instances", err)
		return
	}
	lim, err := t.Limits(ctx)
	if err != nil {
		s.engineError(w, r, id, "Instances", err)
		return
	}
	p := instancesPage{page: s.page(id, "Instances", "Instances", crumb{Label: "instances"}),
		Noun: "instances", Query: query(r.URL.Query().Get("q"))}
	p.Self = p.Base + "/instances"
	p.HasFilter = len(list) > 0
	p.Count = strconv.Itoa(len(list))
	if lim.Instances != limits.Unlimited {
		p.Count += " of " + strconv.Itoa(lim.Instances)
	}
	p.Command = fmt.Sprintf("incus launch images:%s web-01 --project %s", s.cfg.Images[0], id.Project())
	p.Notice = s.limitNotice(id.Project(), lim, incus.Usage(list))
	p.CanLaunch = p.Notice == nil
	if p.Notice == nil {
		q := r.URL.Query()
		p.Notice = doneNotice(q.Get("did"), q.Get("name"), "")
	}
	for _, in := range list {
		row := instanceRow{Name: in.Name, Href: p.Base + "/instances/" + in.Name, Image: in.Image, Status: statusOf(in.Status),
			CPU: s.cpuPercent(id.Project(), in), Memory: memoryText(in), IPv4: in.IPv4, Created: s.when(in.CreatedAt)}
		if p.Query == "" || row.matches(p.Query) {
			p.Rows = append(p.Rows, row)
		}
	}
	if len(list) == 0 {
		p.Query = "" // nothing to filter: show the teaching empty state
	}
	s.render(w, r, http.StatusOK, "instances", p)
}

// ---- launch ----

type option struct {
	Value, Label string
	Selected     bool
}

type launchPage struct {
	page
	Name, NameError, MemoryError, Help, Command, Taken string
	Images, Memory                                     []option
	FreeMemory                                         int64
	FreeSlots                                          int
	CanLaunch                                          bool
	// LAN is set when the operator let this project onto the host's LAN.
	LAN *launchLAN
}

// launchLAN is the network part of the form, for a project with a LAN slice.
type launchLAN struct {
	Networks                    []option
	Static                      bool
	Address, AddressError       string
	Range, Prefix, Gateway, DNS string
}

// Network choices on the launch form.
const (
	netStatic = "lan-static"
	netDHCP   = "lan-dhcp"
	netNAT    = "nat"
)

type launchInput struct {
	Name, Image, Net, Address string
	Memory                    int64
}

func launchCommand(in launchInput, project string) string {
	image, extra := in.Image, ""
	switch in.Net {
	case netStatic:
		image, extra = incus.CloudVariant(in.Image), " --network "+lan.Network+" -c cloud-init.network-config=…"
		if lan.NeedsUserData(in.Image) {
			extra += " -c cloud-init.user-data=…"
		}
	case netDHCP:
		extra = " --network " + lan.Network
	}
	return fmt.Sprintf("incus launch images:%s %s --project %s -c limits.memory=%s%s", image, in.Name, project, limits.IncusSize(in.Memory), extra)
}

// usedLAN is every LAN address this project's instances hold or were given.
func usedLAN(list []incus.Instance) map[string]bool {
	used := map[string]bool{}
	for _, in := range list {
		if a := in.Config[incus.KeyLANAddress]; a != "" {
			used[a] = true
		}
		for _, a := range in.IPv4 {
			used[a] = true
		}
	}
	return used
}

// launchView builds the form for the given field values.
func (s *Server) launchView(id identity.Identity, list []incus.Instance, lim limits.Limits, cfg map[string]string, in launchInput) launchPage {
	p := launchPage{page: s.page(id, "Instances", "Launch instance", crumb{Label: "instances", Href: "/p/" + id.Project() + "/instances"}, crumb{Label: "new"})}
	usage := incus.Usage(list)
	p.FreeSlots, p.FreeMemory = lim.Remaining(usage)
	taken := map[string]bool{}
	for _, i := range list {
		taken[i.Name] = true
		p.Taken += i.Name + " "
	}
	p.Taken = strings.TrimSpace(p.Taken)
	if in.Name == "" {
		for n := 1; ; n++ {
			if in.Name = fmt.Sprintf("web-%02d", n); !taken[in.Name] {
				break
			}
		}
	}
	if in.Image == "" {
		in.Image = s.cfg.Images[0]
	}
	if in.Memory == 0 {
		// Prefer 1 GiB, as the CLI examples do, when it is offered and fits.
		in.Memory = s.cfg.MemoryOptions[0]
		for _, m := range s.cfg.MemoryOptions {
			if m == 1<<30 && (p.FreeMemory == limits.Unlimited || m <= p.FreeMemory) {
				in.Memory = m
			}
		}
	}
	if g, ok := lanGrant(cfg); ok {
		if in.Net == "" {
			in.Net = netStatic
		}
		used := usedLAN(list)
		if in.Address == "" {
			if a := g.Next(used); a.IsValid() {
				in.Address = a.String()
			}
		}
		l := &launchLAN{Static: in.Net == netStatic, Address: in.Address, Range: g.Range.String(),
			Prefix: "/" + strconv.Itoa(g.Subnet.Bits()), Gateway: g.Gateway.String()}
		var dns []string
		for _, d := range g.DNS {
			dns = append(dns, d.String())
		}
		l.DNS = strings.Join(dns, ", ")
		for _, o := range []option{
			{Value: netStatic, Label: "LAN, fixed address"},
			{Value: netDHCP, Label: "LAN, address from the LAN's DHCP"},
			{Value: netNAT, Label: "Private, behind NAT"},
		} {
			o.Selected = o.Value == in.Net
			l.Networks = append(l.Networks, o)
		}
		p.LAN = l
	} else {
		in.Net, in.Address = netNAT, ""
	}
	p.Name = in.Name
	for _, img := range s.cfg.Images {
		p.Images = append(p.Images, option{Value: img, Label: img, Selected: img == in.Image})
	}
	for _, m := range s.cfg.MemoryOptions {
		p.Memory = append(p.Memory, option{Value: strconv.FormatInt(m, 10), Label: limits.FormatSize(m), Selected: m == in.Memory})
	}
	p.Notice = s.limitNotice(id.Project(), lim, usage)
	p.CanLaunch = p.Notice == nil
	if p.CanLaunch {
		var parts []string
		if p.FreeMemory != limits.Unlimited && in.Memory <= p.FreeMemory {
			parts = append(parts, limits.FormatSize(p.FreeMemory-in.Memory)+" of memory")
		}
		if p.FreeSlots != limits.Unlimited {
			parts = append(parts, plural(p.FreeSlots-1, "instance slot"))
		}
		if len(parts) > 0 {
			p.Help = fmt.Sprintf("After this launch, project %s will have %s left.", id.Project(), strings.Join(parts, " and "))
		}
	}
	if names.Instance(in.Name) != nil {
		in.Name = "NAME"
	}
	p.Command = launchCommand(in, id.Project())
	return p
}

// lanGrant is the project's LAN slice, but only when the project may also
// attach NICs to the LAN network. The engine decides either way.
func lanGrant(cfg map[string]string) (lan.Grant, bool) {
	g, ok := lan.FromProject(cfg)
	if !ok {
		return g, false
	}
	for _, n := range strings.Split(cfg["restricted.networks.access"], ",") {
		if strings.TrimSpace(n) == lan.Network {
			return g, true
		}
	}
	return g, false
}

func (s *Server) launchState(ctx context.Context, t incus.Tenant) ([]incus.Instance, limits.Limits, map[string]string, error) {
	list, err := t.Instances(ctx)
	if err != nil {
		return nil, limits.Limits{}, nil, err
	}
	cfg, err := t.ProjectConfig(ctx)
	if err != nil {
		return nil, limits.Limits{}, nil, err
	}
	lim, err := limits.FromProjectConfig(cfg)
	return list, lim, cfg, err
}

func (s *Server) launchForm(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	list, lim, cfg, err := s.launchState(ctx, t)
	if err != nil {
		s.engineError(w, r, id, "Instances", err)
		return
	}
	s.render(w, r, http.StatusOK, "launch", s.launchView(id, list, lim, cfg, launchInput{}))
}

func (s *Server) launch(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	ctx, cancel := context.WithTimeout(r.Context(), launchTimeout)
	defer cancel()
	in := launchInput{Name: r.PostForm.Get("name"), Image: r.PostForm.Get("image"),
		Net: r.PostForm.Get("network"), Address: strings.TrimSpace(r.PostForm.Get("address"))}
	in.Memory, _ = strconv.ParseInt(r.PostForm.Get("memory"), 10, 64)
	name, image, memory := in.Name, in.Image, in.Memory

	list, lim, cfg, err := s.launchState(ctx, t)
	if err != nil {
		s.engineError(w, r, id, "Instances", err)
		return
	}
	grant, onLAN := lanGrant(cfg)
	if in.Net == "" {
		in.Net = netNAT
	}
	// The image, memory limit and network must be ones the form offers. A
	// value from anywhere else is not corrected, it is refused.
	imageOK, memoryOK := false, false
	for _, img := range s.cfg.Images {
		imageOK = imageOK || img == image
	}
	for _, m := range s.cfg.MemoryOptions {
		memoryOK = memoryOK || m == memory
	}
	netOK := in.Net == netNAT || (onLAN && (in.Net == netStatic || in.Net == netDHCP))
	if !imageOK || !memoryOK || !netOK {
		p := s.launchView(id, list, lim, cfg, launchInput{Name: name})
		p.Notice = &notice{"danger", "That image, memory limit or network is not one this console offers. Choose from the lists and launch again. Nothing was created."}
		s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
		return
	}
	p := s.launchView(id, list, lim, cfg, in)
	if err := names.Instance(name); err != nil {
		p.NameError = "Use lowercase letters, digits and hyphens, starting with a letter and not ending with a hyphen, 31 characters at most."
		s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
		return
	}
	for _, i := range list {
		if i.Name == name {
			p.NameError = fmt.Sprintf("An instance named %s already exists in project %s.", name, id.Project())
			s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
			return
		}
	}
	var nic incus.NIC
	switch in.Net {
	case netDHCP:
		nic.Network = lan.Network
	case netStatic:
		if err := grant.Check(in.Address, usedLAN(list)); err != nil {
			p.LAN.AddressError = capitalise(err.Error()) + "."
			s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
			return
		}
		addr := netip.MustParseAddr(in.Address)
		nic = incus.NIC{Network: lan.Network, Address: addr.String(), NetworkConfig: grant.NetworkConfig(addr), UserData: grant.UserData(in.Image)}
	}
	if err := limits.CheckLaunch(id.Project(), lim, incus.Usage(list), memory); err != nil {
		if errors.Is(err, limits.ErrMemoryLimit) {
			p.MemoryError = err.Error()
		}
		// The instance limit is already the page's callout.
		s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
		return
	}

	err = t.Launch(ctx, name, image, memory, id.Email(), nic)
	switch {
	case err == nil:
		s.record(id, "launch", name, image, nil)
		redirect(w, r, p.Base+"/instances/"+name, "did", "launch")
	case errors.Is(err, incus.ErrStillRunning):
		s.record(id, "launch", name, image, nil)
		redirect(w, r, p.Base+"/instances", "did", "launching", "name", name)
	case incus.IsRefused(err):
		s.record(id, "launch", name, image, err)
		p.Notice = &notice{"danger", refusal(name+" was not launched", err)}
		s.render(w, r, http.StatusUnprocessableEntity, "launch", p)
	default:
		s.record(id, "launch", name, image, err)
		s.engineError(w, r, id, "Instances", err)
	}
}

func capitalise(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// ---- one instance ----

type instancePage struct {
	page
	Name, Here, Self string
	Status           status
	Running          bool
	Tabs             []navItem
	Query, Noun      string
}

type overviewPage struct {
	instancePage
	Image, UIDBase, Memory, Privileged, Command, SnapshotsLost string
	IPv4                                                       []string
	Created                                                    when
}

// instance loads the instance named in the URL, or answers 404.
func (s *Server) instance(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) (incus.Instance, bool) {
	name := r.PathValue("name")
	if names.Instance(name) != nil {
		s.notFound(w, r, id, "Instances", "instance", "that")
		return incus.Instance{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	in, err := t.Instance(ctx, name)
	if incus.IsNotFound(err) {
		s.notFound(w, r, id, "Instances", "instance", name)
		return incus.Instance{}, false
	}
	if err != nil {
		s.engineError(w, r, id, "Instances", err)
		return incus.Instance{}, false
	}
	return in, true
}

func (s *Server) instancePage(r *http.Request, id identity.Identity, in incus.Instance, tab string) instancePage {
	base := "/p/" + id.Project() + "/instances"
	here := base + "/" + in.Name
	crumbs := []crumb{{Label: "instances", Href: base}, {Label: in.Name, Href: here}}
	self := here
	if tab != "overview" {
		crumbs = append(crumbs, crumb{Label: tab})
		self = here + "/" + tab
	}
	p := instancePage{page: s.page(id, "Instances", in.Name, crumbs...), Name: in.Name, Here: here, Self: self,
		Status: statusOf(in.Status), Running: in.Status != incus.StatusStopped && in.Status != incus.StatusError}
	for _, tb := range []string{"overview", "snapshots", "config", "activity"} {
		href := here
		if tb != "overview" {
			href += "/" + tb
		}
		p.Tabs = append(p.Tabs, navItem{Label: strings.ToUpper(tb[:1]) + tb[1:], Href: href, Current: tb == tab})
	}
	q := r.URL.Query()
	p.Notice = doneNotice(q.Get("did"), in.Name, q.Get("snap"))
	p.Query = query(q.Get("q"))
	return p
}

func (s *Server) overviewView(r *http.Request, id identity.Identity, in incus.Instance) overviewPage {
	p := overviewPage{instancePage: s.instancePage(r, id, in, "overview"), Image: in.Image, IPv4: in.IPv4,
		Memory: memoryText(in), Created: s.when(in.CreatedAt), Privileged: "no",
		SnapshotsLost: plural(len(in.Snapshots), "snapshot")}
	if in.UIDBase >= 0 {
		p.UIDBase = strconv.FormatInt(in.UIDBase, 10)
	}
	if v := in.Config["security.privileged"]; v == "true" || v == "1" {
		p.Privileged = "yes"
	}
	var size int64
	for _, sn := range in.Snapshots {
		size += sn.Size
	}
	if size > 0 {
		p.SnapshotsLost += " (" + limits.FormatSize(size) + ")"
	}
	if in.Running() {
		p.Command = fmt.Sprintf("incus exec %s --project %s -- sh", in.Name, id.Project())
	} else {
		p.Command = fmt.Sprintf("incus start %s --project %s", in.Name, id.Project())
	}
	return p
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	if in, ok := s.instance(w, r, id, t); ok {
		s.render(w, r, http.StatusOK, "overview", s.overviewView(r, id, in))
	}
}

// act handles the buttons of an instance: start, stop, restart and delete.
func (s *Server) act(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	in, ok := s.instance(w, r, id, t)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), changeTimeout)
	defer cancel()
	base := "/p/" + id.Project() + "/instances"
	do := r.PostForm.Get("do")
	problem := func(status int, text string) {
		p := s.overviewView(r, id, in)
		p.Notice = &notice{"danger", text}
		s.render(w, r, status, "overview", p)
	}
	var err error
	switch do {
	case incus.ActionStart, incus.ActionStop, incus.ActionRestart:
		err = t.SetState(ctx, in.Name, do)
	case "delete":
		// The typed name is compared here, on the server, byte for byte. The
		// disabled button in the page is a courtesy; this is the rule.
		if r.PostForm.Get("confirm") != in.Name {
			problem(http.StatusUnprocessableEntity, fmt.Sprintf("Type %s exactly to delete it. Nothing was deleted.", in.Name))
			return
		}
		err = t.Delete(ctx, in.Name)
	default:
		problem(http.StatusUnprocessableEntity, "That action is not one this console offers. Nothing was changed.")
		return
	}
	switch {
	case err == nil || errors.Is(err, incus.ErrStillRunning):
		s.record(id, do, in.Name, "", nil)
		if do == "delete" {
			redirect(w, r, base, "did", "delete", "name", in.Name)
		} else {
			redirect(w, r, base+"/"+in.Name, "did", do)
		}
	case incus.IsRefused(err):
		s.record(id, do, in.Name, "", err)
		problem(http.StatusConflict, refusal(fmt.Sprintf("%s could not %s", in.Name, do), err))
	default:
		s.record(id, do, in.Name, "", err)
		s.engineError(w, r, id, "Instances", err)
	}
}

type snapshotRow struct {
	Name, Instance, Size string
	Created              when
}

type snapshotsPage struct {
	instancePage
	Rows    []snapshotRow
	Command string
}

func (s *Server) snapshotsView(r *http.Request, id identity.Identity, in incus.Instance) snapshotsPage {
	p := snapshotsPage{instancePage: s.instancePage(r, id, in, "snapshots"),
		Command: fmt.Sprintf("incus snapshot create %s --project %s", in.Name, id.Project())}
	p.Noun = "snapshots"
	p.HasFilter = len(in.Snapshots) > 0
	for i := len(in.Snapshots) - 1; i >= 0; i-- { // newest first
		sn := in.Snapshots[i]
		if p.Query == "" || strings.Contains(sn.Name, p.Query) {
			p.Rows = append(p.Rows, snapshotRow{Name: sn.Name, Instance: in.Name, Size: limits.FormatSize(sn.Size), Created: s.when(sn.CreatedAt)})
		}
	}
	if len(in.Snapshots) == 0 {
		p.Query = ""
	}
	return p
}

func (s *Server) snapshots(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	if in, ok := s.instance(w, r, id, t); ok {
		s.render(w, r, http.StatusOK, "snapshots", s.snapshotsView(r, id, in))
	}
}

func (s *Server) snapshot(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	in, ok := s.instance(w, r, id, t)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), changeTimeout)
	defer cancel()
	taken := map[string]bool{}
	for _, sn := range in.Snapshots {
		taken[sn.Name] = true
	}
	name := ""
	for n := 0; ; n++ { // the engine's own naming scheme: snap0, snap1, …
		if name = "snap" + strconv.Itoa(n); !taken[name] {
			break
		}
	}
	err := t.Snapshot(ctx, in.Name, name)
	switch {
	case err == nil || errors.Is(err, incus.ErrStillRunning):
		s.record(id, "snapshot", in.Name, name, nil)
		redirect(w, r, "/p/"+id.Project()+"/instances/"+in.Name+"/snapshots", "did", "snapshot", "snap", name)
	case incus.IsRefused(err):
		s.record(id, "snapshot", in.Name, name, err)
		p := s.snapshotsView(r, id, in)
		p.Notice = &notice{"danger", refusal("No snapshot of "+in.Name+" was taken", err)}
		s.render(w, r, http.StatusConflict, "snapshots", p)
	default:
		s.record(id, "snapshot", in.Name, name, err)
		s.engineError(w, r, id, "Instances", err)
	}
}

type prop struct{ Key, Value string }

type configPage struct {
	instancePage
	Props []prop
	// PolicyNote belongs to the tab body, below the tabs. It gives way to
	// a notice about the page as a whole: one callout per page.
	PolicyNote string
}

func (s *Server) config(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	in, ok := s.instance(w, r, id, t)
	if !ok {
		return
	}
	p := configPage{instancePage: s.instancePage(r, id, in, "config")}
	if p.Notice == nil {
		p.PolicyNote = "The three security settings are fixed by project policy. Only your operator can change them."
	}
	get := func(key, def string) string {
		if v := in.Config[key]; v != "" {
			return v
		}
		return def
	}
	p.Props = []prop{
		{"limits.memory", get("limits.memory", "not set")},
		{"security.privileged", get("security.privileged", "false")},
		{"security.idmap.isolated", get("security.idmap.isolated", "false")},
		{"security.nesting", get("security.nesting", "false")},
	}
	s.render(w, r, http.StatusOK, "config", p)
}

type instanceActivityPage struct {
	instancePage
	Rows []activityRow
}

func (s *Server) instanceActivity(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	in, ok := s.instance(w, r, id, t)
	if !ok {
		return
	}
	entries, err := s.cfg.Audit.Recent(id.Project(), in.Name, maxActivity)
	if err != nil {
		s.cfg.Log.Printf("audit log read failed: %v", err)
	}
	p := instanceActivityPage{instancePage: s.instancePage(r, id, in, "activity")}
	p.Noun = "activity"
	p.HasFilter = len(entries) > 0
	p.Rows = s.activityRows(entries, p.Query)
	if len(entries) == 0 {
		p.Query = ""
	}
	s.render(w, r, http.StatusOK, "instance-activity", p)
}

// ---- volumes, activity, limits ----

type volumesPage struct {
	page
	Command string
}

func (s *Server) volumes(w http.ResponseWriter, r *http.Request, id identity.Identity, _ incus.Tenant) {
	p := volumesPage{page: s.page(id, "Volumes", "Volumes", crumb{Label: "volumes"}),
		Command: fmt.Sprintf("incus storage volume create default data --project %s", id.Project())}
	s.render(w, r, http.StatusOK, "volumes", p)
}

func (s *Server) volume(w http.ResponseWriter, r *http.Request, id identity.Identity, _ incus.Tenant) {
	name := r.PathValue("name")
	if names.Instance(name) != nil {
		name = "that"
	}
	s.notFound(w, r, id, "Volumes", "volume", name)
}

type activityPage struct {
	page
	Count, Query, Noun, Self string
	Rows                     []activityRow
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request, id identity.Identity, _ incus.Tenant) {
	entries, err := s.cfg.Audit.Recent(id.Project(), "", maxActivity)
	if err != nil {
		s.cfg.Log.Printf("audit log read failed: %v", err)
		s.fail(w, r, id, http.StatusInternalServerError, "Activity", "The activity log could not be read. Nothing was changed. Ask your operator to check /var/log/lxc-ui.")
		return
	}
	p := activityPage{page: s.page(id, "Activity", "Activity", crumb{Label: "activity"}), Noun: "activity",
		Query: query(r.URL.Query().Get("q")), Count: strconv.Itoa(len(entries))}
	p.Self = p.Base + "/activity"
	p.HasFilter = len(entries) > 0
	p.Rows = s.activityRows(entries, p.Query)
	if len(entries) == 0 {
		p.Query = ""
	}
	s.render(w, r, http.StatusOK, "activity", p)
}

type usageRow struct {
	Label, Text string
	Max, Value  int64
	Full        bool
}

type limitsPage struct {
	page
	Usage []usageRow
	Props []prop
}

func (s *Server) limits(w http.ResponseWriter, r *http.Request, id identity.Identity, t incus.Tenant) {
	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	list, err := t.Instances(ctx)
	if err != nil {
		s.engineError(w, r, id, "Limits", err)
		return
	}
	cfg, err := t.ProjectConfig(ctx)
	if err != nil {
		s.engineError(w, r, id, "Limits", err)
		return
	}
	lim, err := limits.FromProjectConfig(cfg)
	if err != nil {
		s.engineError(w, r, id, "Limits", err)
		return
	}
	u := incus.Usage(list)
	p := limitsPage{page: s.page(id, "Limits", "Limits", crumb{Label: "limits"})}
	p.Notice = s.limitNotice(id.Project(), lim, u)
	if p.Notice == nil {
		p.Notice = &notice{"", "Limits are set by your operator. Deleting an instance frees its slot and its memory at once."}
	}
	inst := usageRow{Label: "Instances", Text: strconv.Itoa(u.Instances) + " of no limit"}
	if lim.Instances != limits.Unlimited {
		inst = usageRow{Label: "Instances", Text: fmt.Sprintf("%d of %d", u.Instances, lim.Instances),
			Max: int64(max(lim.Instances, 1)), Value: int64(min(u.Instances, lim.Instances)), Full: u.Instances >= lim.Instances}
	}
	mem := usageRow{Label: "Memory allocated", Text: limits.FormatSize(u.MemoryBytes) + " of no limit"}
	if lim.MemoryBytes != limits.Unlimited {
		mem = usageRow{Label: "Memory allocated", Text: limits.FormatSize(u.MemoryBytes) + " of " + limits.FormatSize(lim.MemoryBytes),
			Max: max(lim.MemoryBytes, 1), Value: min(u.MemoryBytes, lim.MemoryBytes), Full: u.MemoryBytes >= lim.MemoryBytes}
	}
	p.Usage = []usageRow{inst, mem}
	// Read from the project itself, so the page cannot claim a policy the
	// project does not have.
	restricted := cfg["restricted"] == "true"
	policy := func(key, def string) string {
		if !restricted {
			return "allow"
		}
		if v := cfg[key]; v != "" {
			return v
		}
		return def
	}
	allowed := map[bool]string{true: "allowed", false: "not allowed"}
	disks := map[string]string{"managed": "storage pools only", "block": "none", "allow": "host paths allowed"}
	p.Props = []prop{
		{"Privileged instances", allowed[policy("restricted.containers.privilege", "unprivileged") == "allow"]},
		{"Nesting", allowed[policy("restricted.containers.nesting", "block") == "allow"]},
		{"Disk sources", disks[policy("restricted.devices.disk", "managed")]},
	}
	s.render(w, r, http.StatusOK, "limits", p)
}
