package ctl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute") + " ago"
	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago"
	}
	return plural(int(d/(24*time.Hour)), "day") + " ago"
}

// status prints one line per part of the machine. It changes nothing.
func (e *Env) status(ctx context.Context) error {
	admin := e.Admin()
	if srv, err := admin.Server(ctx); err != nil {
		e.printf("%-9s %-18s %s\n", "engine", "incus", "DOWN: "+err.Error())
	} else {
		e.printf("%-9s %-18s active   api %s\n", "engine", "incus "+srv.Environment.ServerVersion, srv.Config["core.https_address"])
	}

	release := "unknown"
	if b, err := os.ReadFile(e.P(pathRelease)); err == nil {
		release = strings.TrimSpace(string(b))
	}
	state := "idle (starts on the next request)"
	if pids, _ := e.unitPIDs(AppUnit); len(pids) > 0 {
		state = "active"
	}
	if _, err := os.Stat(e.P(pathSocket)); err != nil {
		state = "DOWN: " + pathSocket + " is missing"
	}
	e.printf("%-9s %-18s %-8s %s\n", "app", "lxc-ui "+release, state, pathSocket)

	tunnel := "DOWN: no answer from cloudflared on " + TunnelMetrics
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+TunnelMetrics+"/ready", nil)
	if resp, err := e.HTTP.Do(req); err == nil {
		var ready struct {
			ReadyConnections int `json:"readyConnections"`
		}
		json.NewDecoder(resp.Body).Decode(&ready)
		resp.Body.Close()
		if resp.StatusCode == 200 && ready.ReadyConnections > 0 {
			tunnel = "connected, " + plural(ready.ReadyConnections, "edge connection")
		} else {
			tunnel = "DISCONNECTED: cloudflared has no connection to Cloudflare"
		}
	}
	e.printf("%-9s %-18s %s\n", "tunnel", "cloudflared", tunnel)

	m, err := e.readMap()
	if err != nil {
		e.printf("%-9s %s\n", "tenants", "UNUSABLE MAP: "+err.Error())
	} else {
		projects := map[string]bool{}
		for _, p := range m {
			projects[p] = true
		}
		names := make([]string, 0, len(projects))
		for p := range projects {
			names = append(names, p)
		}
		sort.Strings(names)
		var parts []string
		for _, p := range names {
			h, err := tenancy.Inspect(ctx, admin, p)
			switch {
			case err != nil:
				parts = append(parts, p+" (engine error)")
			case !h.Exists:
				parts = append(parts, p+" (PROJECT MISSING)")
			default:
				parts = append(parts, fmt.Sprintf("%s (%s)", p, plural(len(h.Instances), "container")))
			}
		}
		e.printf("%-9s %-18d %s\n", "tenants", len(names), strings.Join(parts, ", "))
	}

	if rep, err := e.lastReport(); err != nil {
		e.printf("%-9s %s\n", "verify", "never run. Run: lxc-uictl verify")
	} else {
		passed, failed := rep.Counts()
		line := fmt.Sprintf("%d/%d passed %s", passed, passed+failed, ago(e.Now().Sub(rep.Time)))
		for _, r := range rep.Results {
			if !r.OK {
				line += fmt.Sprintf("\n          FAIL %s: %s", r.Name, r.Detail)
			}
		}
		e.printf("%-9s %s\n", "verify", line)
	}
	return nil
}
