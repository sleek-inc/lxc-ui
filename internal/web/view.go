package web

import (
	"fmt"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/audit"
	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/limits"
	"github.com/sleek-inc/lxc-ui/internal/names"
)

type navItem struct {
	Label, Href string
	Current     bool
}

type crumb struct {
	Label, Href string // the last crumb has no Href
}

// notice is the one callout a page may carry. Kind is "", "warn" or "danger".
type notice struct {
	Kind, Text string
}

type when struct {
	Text  string // "12 minutes ago" or "2026-11-02"
	ISO   string // machine form, for <time datetime>
	Exact string // "2026-11-02 09:14:07 UTC", for the title attribute
}

type status struct {
	Word     string // the engine's own state name
	Modifier string // running, stopped, frozen, error, or "" for anything else
}

// page is what every template gets.
type page struct {
	Title   string
	Project string
	Email   string
	Asset   string
	CSRF    string
	Base    string // /p/{project}
	Nav     []navItem
	Crumbs  []crumb
	Notice  *notice
	// HasFilter shows the "/" keyboard hint in the top bar.
	HasFilter bool
}

func (s *Server) page(id identity.Identity, section, title string, crumbs ...crumb) page {
	base := "/p/" + id.Project()
	p := page{Title: title, Project: id.Project(), Email: id.Email(), Asset: s.asset, Base: base,
		CSRF: s.cfg.CSRF.Token(id.Email(), id.Project())}
	for _, n := range []string{"Instances", "Volumes", "Activity", "Limits"} {
		href := base + "/" + strings.ToLower(n)
		p.Nav = append(p.Nav, navItem{Label: n, Href: href, Current: n == section})
	}
	// Breadcrumbs mirror the address. The project segment links home.
	p.Crumbs = append([]crumb{{Label: id.Project(), Href: base + "/instances"}}, crumbs...)
	p.Crumbs[len(p.Crumbs)-1].Href = ""
	return p
}

func (s *Server) when(t time.Time) when {
	if t.IsZero() {
		return when{}
	}
	t = t.UTC()
	w := when{ISO: t.Format(time.RFC3339), Exact: t.Format("2006-01-02 15:04:05 UTC")}
	d := s.cfg.Now().Sub(t)
	switch {
	case d < 0 || d >= 24*time.Hour:
		w.Text = t.Format("2006-01-02")
	case d < time.Minute:
		w.Text = "just now"
	case d < time.Hour:
		w.Text = plural(int(d/time.Minute), "minute") + " ago"
	default:
		w.Text = plural(int(d/time.Hour), "hour") + " ago"
	}
	return w
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func statusOf(s string) status {
	st := status{Word: strings.ToLower(s)}
	switch s {
	case incus.StatusRunning:
		st.Modifier = "running"
	case incus.StatusStopped:
		st.Modifier = "stopped"
	case incus.StatusFrozen:
		st.Modifier = "frozen"
	case incus.StatusError:
		st.Modifier = "error"
	}
	return st
}

type cpuSample struct {
	nanos   int64
	at      time.Time
	percent string
}

// cpuPercent turns the engine's cumulative CPU time into a percentage of one
// core, averaged since the last time this instance was shown. The first view
// of an instance has no earlier sample and shows nothing.
func (s *Server) cpuPercent(project string, in incus.Instance) string {
	if !in.Running() {
		return ""
	}
	now := s.cfg.Now()
	key := project + "/" + in.Name
	s.cpuMu.Lock()
	defer s.cpuMu.Unlock()
	prev, ok := s.cpu[key]
	if len(s.cpu) > 4096 {
		for k, v := range s.cpu {
			if now.Sub(v.at) > 10*time.Minute {
				delete(s.cpu, k)
			}
		}
	}
	dt := now.Sub(prev.at)
	if !ok || in.CPUNanos < prev.nanos {
		s.cpu[key] = cpuSample{nanos: in.CPUNanos, at: now}
		return ""
	}
	if dt < time.Second {
		return prev.percent
	}
	pct := fmt.Sprintf("%.1f%%", float64(in.CPUNanos-prev.nanos)/float64(dt.Nanoseconds())*100)
	s.cpu[key] = cpuSample{nanos: in.CPUNanos, at: now, percent: pct}
	return pct
}

func memoryText(in incus.Instance) string {
	if in.MemoryLimit == 0 {
		return limits.FormatSize(in.MemoryUsage)
	}
	return limits.FormatSize(in.MemoryUsage) + " of " + limits.FormatSize(in.MemoryLimit)
}

type instanceRow struct {
	Name, Href, Image, CPU, Memory string
	Status                         status
	IPv4                           []string
	Created                        when
}

func (r instanceRow) matches(q string) bool {
	hay := strings.ToLower(r.Name + " " + r.Status.Word + " " + r.Image + " " + strings.Join(r.IPv4, " "))
	return strings.Contains(hay, q)
}

type activityRow struct {
	When     when
	Action   string
	Instance string
	Href     string // "" when the instance name can no longer be linked
	By       string
	Failed   string
}

func (s *Server) activityRows(base string, entries []audit.Entry, q string) []activityRow {
	rows := make([]activityRow, 0, len(entries))
	for _, e := range entries {
		r := activityRow{When: s.when(e.Time), Action: e.Action, Instance: e.Instance, By: e.Email}
		if e.Detail != "" {
			r.Action += " " + e.Detail
		}
		if !e.OK {
			r.Failed = "failed"
			if e.Error != "" {
				r.Failed += ": " + e.Error
			}
		}
		if names.Instance(e.Instance) == nil {
			r.Href = base + "/instances/" + e.Instance
		}
		if q == "" || strings.Contains(strings.ToLower(r.Action+" "+r.Instance+" "+r.By+" "+r.Failed), q) {
			rows = append(rows, r)
		}
	}
	return rows
}

// query returns the normalised ?q= filter.
func query(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) > 64 {
		v = v[:64]
	}
	return v
}

// limitNotice is the sentence a page shows when the project has no room
// left. It returns nil while there is room for the smallest instance.
func (s *Server) limitNotice(project string, l limits.Limits, u limits.Usage) *notice {
	smallest := s.cfg.MemoryOptions[0]
	for _, m := range s.cfg.MemoryOptions {
		smallest = min(smallest, m)
	}
	slots, free := l.Remaining(u)
	switch {
	case slots == 0:
		return &notice{"warn", fmt.Sprintf("Project %s is at its limit of %d instances. Delete one or ask your operator to raise the limit.", project, l.Instances)}
	case free != limits.Unlimited && free < smallest:
		return &notice{"warn", fmt.Sprintf("Project %s has %s of its %s of memory left, which is less than the smallest instance. Delete one or ask your operator to raise the limit.",
			project, limits.FormatSize(free), limits.FormatSize(l.MemoryBytes))}
	}
	return nil
}

// doneNotice turns the ?did=&name= pair a redirect carries into a sentence.
// Both values are checked, so a crafted link can only show one of these
// fixed sentences about a validly shaped name.
func doneNotice(did, name, snap string) *notice {
	if names.Instance(name) != nil {
		return nil
	}
	switch did {
	case "launch":
		return &notice{"", name + " is running."}
	case "launching":
		return &notice{"", name + " is still being created. Reload in a moment."}
	case "start":
		return &notice{"", name + " started."}
	case "stop":
		return &notice{"", name + " stopped. Its disk and snapshots are kept."}
	case "restart":
		return &notice{"", name + " restarted."}
	case "delete":
		return &notice{"", name + " deleted. Its slot and its memory are free again."}
	case "snapshot":
		if names.Snapshot(snap) == nil {
			return &notice{"", "Snapshot " + snap + " of " + name + " created."}
		}
	}
	return nil
}
