package ctl

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/sleek-inc/lxc-ui/internal/names"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

func (e *Env) printSteps(steps []tenancy.Step, dryRun bool) {
	for _, s := range steps {
		switch {
		case dryRun && s.Changed:
			e.step("would "+s.Verb, s.What)
		case dryRun:
			e.step("in place", s.What)
		case s.Changed:
			e.step("ok", s.What)
		default:
			e.step("ok", s.What+" (already in place)")
		}
	}
}

func (e *Env) accessTodo(verb, email string) {
	cfg, err := e.Config()
	app := "the lxc-ui application"
	if err == nil {
		app = "the application for " + cfg.Hostname
	}
	e.step("todo", fmt.Sprintf("%s %s in the Access policy", verb, email))
	e.printf("              No Cloudflare token is kept on this machine, so this one step is yours:\n")
	e.printf("              Cloudflare Zero Trust > Access controls > Applications > %s > Policies.\n", app)
}

func (e *Env) tenantList(ctx context.Context) error {
	m, err := e.readMap()
	if err != nil {
		return err
	}
	emails := make([]string, 0, len(m))
	for em := range m {
		emails = append(emails, em)
	}
	sort.Strings(emails)
	if len(emails) == 0 {
		e.printf("no tenants yet. Add one with: lxc-uictl tenant add EMAIL\n")
		return nil
	}
	admin := e.Admin()
	for _, em := range emails {
		h, err := tenancy.Inspect(ctx, admin, m[em])
		switch {
		case err != nil:
			e.printf("%-32s %-20s engine error: %v\n", em, m[em], err)
		case !h.Exists:
			e.printf("%-32s %-20s PROJECT MISSING\n", em, m[em])
		default:
			e.printf("%-32s %-20s %s\n", em, m[em], plural(len(h.Instances), "container"))
		}
	}
	return nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func (e *Env) tenantAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tenant add", flag.ContinueOnError)
	project := fs.String("project", "", "")
	containers := fs.Int("containers", tenancy.DefaultContainers, "")
	memory := fs.String("memory", tenancy.DefaultMemory, "")
	dryRun := fs.Bool("dry-run", false, "")
	raw, err := parse(fs, args)
	if err != nil {
		return err
	}
	if raw == "" {
		return usagef("tenant add needs an email address")
	}
	email, err := names.NormalizeEmail(raw)
	if err != nil {
		return usagef("%q is not an email address this tool accepts", raw)
	}
	explicit := *project != ""
	if !explicit {
		if *project, err = names.ProjectFromEmail(email); err != nil {
			return usagef("cannot derive a project name from %s; pass --project NAME", email)
		}
	}
	if err := names.Project(*project); err != nil {
		return usagef("project %q: %v", *project, err)
	}
	if *containers < 1 {
		return usagef("--containers must be at least 1")
	}
	m, err := e.readMap()
	if err != nil {
		return fmt.Errorf("the tenant map is unusable, fix it before adding tenants: %w", err)
	}
	if have, ok := m[email]; ok && have != *project {
		return fmt.Errorf("%s is already a tenant of project %s; an email maps to exactly one project", email, have)
	}
	// A derived name that collides with someone else's project is refused.
	// Sharing a project is possible, but only when asked for by name.
	if !explicit {
		for other, p := range m {
			if p == *project && other != email {
				return fmt.Errorf("project %s already belongs to %s. Pass --project %s to share it, or another name for a separate project", p, other, p)
			}
		}
	}
	st, err := e.store()
	if err != nil {
		return err
	}
	keys, err := e.lanKeys(*project)
	if err != nil {
		return err
	}
	spec := tenancy.Spec{Project: *project, Containers: *containers, Memory: *memory, LAN: keys}
	steps, err := tenancy.Ensure(ctx, e.Admin(), st, spec, *dryRun)
	e.printSteps(steps, *dryRun)
	if err != nil {
		return e.loggedIf(!*dryRun, "tenant add "+email, err)
	}
	_, mapped := m[email]
	switch {
	case *dryRun && !mapped:
		e.step("would map", email+" -> "+*project)
	case *dryRun:
		e.step("in place", "tenant map: "+email+" -> "+*project)
	case mapped:
		e.step("ok", "tenant map (already in place)")
	default:
		// The map line is written last: the login only starts to work once
		// the project it leads to is complete.
		m[email] = *project
		if err := e.writeMap(m); err != nil {
			return e.logged("tenant add "+email, err)
		}
		e.step("ok", "tenant map: "+email+" -> "+*project)
	}
	if *dryRun {
		e.printf("\nNothing was changed. To apply: lxc-uictl tenant add %s%s\n", email, flagIf(explicit, " --project "+*project))
		return nil
	}
	if b, err := os.ReadFile(e.P(pathAccessSeed)); err == nil && strings.TrimSpace(string(b)) == email {
		e.step("ok", email+" is in the Access policy: the installer put it there")
	} else {
		e.accessTodo("allow", email)
		e.printf("              Until then Cloudflare turns %s away at its login page.\n", email)
	}
	return e.logged("tenant add "+email+" project="+*project, nil)
}

func flagIf(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}

func (e *Env) loggedIf(cond bool, command string, err error) error {
	if cond {
		return e.logged(command, err)
	}
	return err
}

func (e *Env) tenantRemove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tenant remove", flag.ContinueOnError)
	confirm := fs.String("confirm", "", "")
	dryRun := fs.Bool("dry-run", false, "")
	raw, err := parse(fs, args)
	if err != nil {
		return err
	}
	if raw == "" {
		return usagef("tenant remove needs an email address")
	}
	email, err := names.NormalizeEmail(raw)
	if err != nil {
		return usagef("%q is not an email address this tool accepts", raw)
	}
	m, err := e.readMap()
	if err != nil {
		return fmt.Errorf("the tenant map is unusable: %w", err)
	}
	project, ok := m[email]
	resuming := false
	if !ok {
		// A removal that failed half way has already unmapped the email.
		// It can be finished by naming the orphaned project, but only one
		// that lxc-uictl itself created and that no login leads to.
		p, err := e.Admin().Project(ctx, *confirm)
		orphan := *confirm != "" && names.Project(*confirm) == nil && err == nil && strings.HasPrefix(p.Description, "lxc-ui tenant")
		for _, mapped := range m {
			orphan = orphan && mapped != *confirm
		}
		if !orphan {
			return fmt.Errorf("%s is not a tenant. See: lxc-uictl tenant list", email)
		}
		project, resuming = *confirm, true
	}
	var others []string
	for other, p := range m {
		if p == project && other != email {
			others = append(others, other)
		}
	}
	sort.Strings(others)
	st, err := e.store()
	if err != nil {
		return err
	}
	admin := e.Admin()

	if *dryRun || *confirm == "" {
		e.step("would unmap", email)
		if len(others) > 0 {
			e.step("would keep", fmt.Sprintf("project %s, still used by %s", project, strings.Join(others, ", ")))
		} else {
			steps, err := tenancy.Remove(ctx, admin, st, project, false, true)
			e.printSteps(steps, true)
			if err != nil {
				return err
			}
		}
		e.printf("\nNothing was changed. This cannot be undone and no backup is taken.\nTo remove: lxc-uictl tenant remove %s --confirm %s\n", email, project)
		if !*dryRun {
			return usagef("tenant remove needs --dry-run or --confirm %s", project)
		}
		return nil
	}
	// The project name has to be typed, exactly.
	if *confirm != project {
		return fmt.Errorf("--confirm %q does not match the project %q of %s. Nothing was changed", *confirm, project, email)
	}
	// Unmap first: from this line on the app answers 403 to this person,
	// whatever else succeeds or fails below.
	if !resuming {
		delete(m, email)
		if err := e.writeMap(m); err != nil {
			return e.logged("tenant remove "+email, err)
		}
	}
	e.step("ok", fmt.Sprintf("unmapped, %s now gets 403", email))
	if len(others) > 0 {
		e.step("kept", fmt.Sprintf("project %s, still used by %s", project, strings.Join(others, ", ")))
	} else {
		steps, err := tenancy.Remove(ctx, admin, st, project, false, false)
		e.printSteps(steps, false)
		if err != nil {
			return e.logged("tenant remove "+email, fmt.Errorf("%w. %s is already locked out; run the same command again to finish", err, email))
		}
	}
	if len(others) == 0 {
		if c, ok, err := e.readLAN(); err == nil && ok {
			if _, had := c.Tenants[project]; had {
				delete(c.Tenants, project)
				if err := e.writeLAN(c); err != nil {
					return e.logged("tenant remove "+email, err)
				}
				e.step("ok", "freed the LAN addresses of project "+project)
			}
		}
	}
	e.accessTodo("remove", email)
	e.printf("              The app already refuses %s; this stops the login page accepting it too.\n", email)
	return e.logged("tenant remove "+email+" project="+project, nil)
}
