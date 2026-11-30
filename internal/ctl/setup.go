package ctl

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// setupHost records what the installer learned about the machine.
func (e *Env) setupHost(args []string) error {
	fs := flag.NewFlagSet("setup host", flag.ContinueOnError)
	ports := fs.String("ssh-ports", "", "")
	admin := fs.String("admin", "", "")
	kit := fs.String("kit-dir", "", "")
	if extra, err := parse(fs, args); err != nil || extra != "" {
		return usagef("setup host takes --ssh-ports, --admin and --kit-dir")
	}
	h := Host{Admin: *admin, KitDir: *kit}
	for _, p := range strings.Split(*ports, ",") {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return usagef("--ssh-ports: %q is not a port", p)
		}
		h.SSHPorts = append(h.SSHPorts, n)
	}
	if !strings.HasPrefix(h.KitDir, "/") || strings.Contains(h.KitDir, "..") || !strings.HasSuffix(h.KitDir, "/.claude") {
		return usagef("--kit-dir must be the absolute path of a .claude directory")
	}
	if h.Admin == "" || strings.ContainsAny(h.Admin, " :/\n") {
		return usagef("--admin must be a login name")
	}
	b, _ := json.MarshalIndent(h, "", "  ")
	if err := writeFile(e.P(pathHost), append(b, '\n'), 0o644, -1, -1); err != nil {
		return err
	}
	e.step("ok", fmt.Sprintf("recorded SSH ports %v and kit directory %s", h.SSHPorts, h.KitDir))
	return nil
}

// setupPin copies the engine's own certificate to where the web app pins it.
// The certificate is public; the key stays with the engine.
func (e *Env) setupPin() error {
	const src = "/var/lib/incus/server.crt"
	b, err := os.ReadFile(e.P(src))
	if err != nil {
		return fmt.Errorf("cannot read the engine's certificate: %w", err)
	}
	if !strings.Contains(string(b), "BEGIN CERTIFICATE") {
		return fmt.Errorf("%s is not a certificate", src)
	}
	if old, err := os.ReadFile(e.P(pathPin)); err == nil && string(old) == string(b) {
		e.step("ok", "engine certificate pinned (already in place)")
		return nil
	}
	if err := writeFile(e.P(pathPin), b, 0o644, -1, -1); err != nil {
		return err
	}
	e.step("ok", "engine certificate pinned at "+pathPin)
	return nil
}

// setupMap creates an empty tenant map if there is none.
func (e *Env) setupMap() error {
	if _, err := os.Stat(e.P(pathMap)); err == nil {
		if _, err := e.readMap(); err != nil {
			return fmt.Errorf("the tenant map exists but is unusable: %w", err)
		}
		e.step("ok", "tenant map (already in place)")
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := e.writeMap(map[string]string{}); err != nil {
		return err
	}
	e.step("ok", "tenant map created at "+pathMap)
	return nil
}

func (e *Env) setupKit() error { return e.installKit() }
