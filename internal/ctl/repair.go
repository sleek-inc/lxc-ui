package ctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

// repair puts back what lxc-uictl manages. It never loosens anything: each
// repair moves the machine toward the state verify expects.
func (e *Env) repair(ctx context.Context, what string) error {
	switch what {
	case "privilege":
		return e.repairPrivilege(ctx)
	case "tenancy":
		return e.repairTenancy(ctx)
	case "kit":
		return e.installKit()
	case "":
		var errs []error
		for _, f := range []func() error{func() error { return e.repairPrivilege(ctx) }, func() error { return e.repairTenancy(ctx) }, e.installKit} {
			if err := f(); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	return usagef("repair takes privilege, tenancy, kit, or nothing for all three")
}

// lockAccounts takes the lock the shadow tools take before editing
// /etc/group, so a concurrent usermod cannot interleave with us.
func (e *Env) lockAccounts() (func(), error) {
	f, err := os.OpenFile(e.P("/etc/.pwd.lock"), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0}
	for i := 0; ; i++ {
		err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lock)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if i >= 50 {
			f.Close()
			return nil, fmt.Errorf("the account database is locked by another program: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// dropMember removes user from the member lists of a group-format file.
// fields are the colon-separated columns that hold comma-separated names.
func dropMember(content, user, keepGroup string, fields ...int) (string, []string) {
	var from []string
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		cols := strings.Split(line, ":")
		if len(cols) < 4 || cols[0] == keepGroup {
			continue
		}
		changed := false
		for _, f := range fields {
			if f >= len(cols) {
				continue
			}
			var keep []string
			for _, m := range strings.Split(cols[f], ",") {
				if m == user {
					changed = true
				} else if m != "" {
					keep = append(keep, m)
				}
			}
			cols[f] = strings.Join(keep, ",")
		}
		if changed {
			from = append(from, cols[0])
			lines[i] = strings.Join(cols, ":")
		}
	}
	return strings.Join(lines, "\n"), from
}

func rewriteKeeping(path, content string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	uid, gid, ok := owner(fi)
	if !ok || os.Geteuid() != 0 {
		uid, gid = -1, -1
	}
	return writeFile(path, []byte(content), fi.Mode().Perm(), uid, gid)
}

func (e *Env) repairPrivilege(ctx context.Context) error {
	acct, err := e.account(AppUser)
	if err != nil {
		return err
	}
	// What cannot be repaired without a judgement call is reported, not
	// guessed at.
	var manual []string
	if !noLogin[acct.Shell] {
		manual = append(manual, fmt.Sprintf("%s has login shell %s; set it to /usr/sbin/nologin with: usermod -s /usr/sbin/nologin %s", AppUser, acct.Shell, AppUser))
	}
	if hits, _ := e.sudoMentions(AppUser); len(hits) > 0 {
		manual = append(manual, "a sudo rule covers "+AppUser+"; remove it by hand with visudo: "+strings.Join(hits, " | "))
	}
	if g, err := e.group(AppUser); err != nil || g.GID != acct.GID {
		manual = append(manual, fmt.Sprintf("%s's primary group is not %s; set it with: usermod -g %s %s", AppUser, AppUser, AppUser, AppUser))
	}

	unlock, err := e.lockAccounts()
	if err != nil {
		return err
	}
	changed := false
	for file, fields := range map[string][]int{"/etc/group": {3}, "/etc/gshadow": {2, 3}} {
		b, err := os.ReadFile(e.P(file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			unlock()
			return err
		}
		out, from := dropMember(string(b), AppUser, AppUser, fields...)
		if len(from) == 0 {
			continue
		}
		if err := rewriteKeeping(e.P(file), out); err != nil {
			unlock()
			return err
		}
		changed = true
		if file == "/etc/group" {
			for _, g := range from {
				e.step("ok", fmt.Sprintf("removed %s from group %s", AppUser, g))
			}
		}
	}
	unlock()
	if !changed {
		e.step("ok", AppUser+" is in no extra group")
	}
	// A running process keeps the groups it started with.
	if err := e.restartApp(ctx); err != nil {
		return err
	}
	e.step("ok", AppUnit+" restarted")
	for _, m := range manual {
		e.step("manual", m)
	}
	if len(manual) > 0 {
		return fmt.Errorf("%d privilege problem(s) need a decision from you; see the lines marked manual", len(manual))
	}
	return nil
}

// repairTenancy re-applies the project policy, default profile and
// certificate of every tenant.
func (e *Env) repairTenancy(ctx context.Context) error {
	m, err := e.readMap()
	if err != nil {
		return fmt.Errorf("the tenant map is unusable: %w", err)
	}
	st, err := e.store()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var errs []error
	for _, p := range m {
		if seen[p] {
			continue
		}
		seen[p] = true
		keys, err := e.lanKeys(p)
		if err != nil {
			return err
		}
		steps, err := tenancy.Ensure(ctx, e.Admin(), st, tenancy.Spec{Project: p, LAN: keys}, false)
		for _, s := range steps {
			if s.Changed {
				e.step("ok", s.What)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("project %s: %w", p, err))
		} else {
			e.step("ok", "project "+p+" matches the tenant policy")
		}
	}
	if len(seen) == 0 {
		e.step("ok", "no tenants to repair")
	}
	return errors.Join(errs...)
}

// installKit copies the release's kit into the admin's ~/.claude, after
// checking every file against the release manifest.
func (e *Env) installKit() error {
	m, err := e.manifest()
	if err != nil {
		return fmt.Errorf("cannot read the release manifest: %w", err)
	}
	host, err := e.Host()
	if err != nil || host.KitDir == "" {
		return fmt.Errorf("the installer did not record where the kit goes; run: lxc-uictl setup host")
	}
	files := m.Prefixed("kit/")
	if len(files) == 0 {
		return errors.New("the release manifest lists no kit files")
	}
	uid, gid := -1, -1
	if e.Root == "" || e.Root == "/" {
		// The kit belongs to the person whose ~/.claude it is.
		if fi, err := os.Stat(filepath.Dir(e.P(host.KitDir))); err == nil {
			uid, gid, _ = owner(fi)
		}
	}
	for _, name := range files {
		rel := strings.TrimPrefix(name, "kit/")
		data, err := os.ReadFile(filepath.Join(e.P(pathKitSource), rel))
		if err != nil {
			return fmt.Errorf("the pristine copy of %s is missing; re-run the installer", rel)
		}
		if err := m.Check(name, data); err != nil {
			return fmt.Errorf("the pristine kit was altered, re-run the installer: %w", err)
		}
		dst := filepath.Join(e.P(host.KitDir), rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if uid >= 0 {
			for d := filepath.Dir(dst); len(d) > len(e.P(host.KitDir))-1; d = filepath.Dir(d) {
				os.Chown(d, uid, gid)
			}
		}
		if err := writeFile(dst, data, 0o644, uid, gid); err != nil {
			return err
		}
	}
	e.step("ok", fmt.Sprintf("Claude Code kit: %d files in %s", len(files), host.KitDir))
	return nil
}
