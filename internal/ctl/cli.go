package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/identity"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

const usage = `lxc-uictl administers an lxc-ui machine. Every change to the machine goes through it.

  lxc-uictl status                      what is running, who the tenants are, last verification
  lxc-uictl verify                      run the 19 security checks; exit 1 if any fails
  lxc-uictl repair [privilege|tenancy|kit]
                                        put back what verify found changed
  lxc-uictl tenant list
  lxc-uictl tenant add EMAIL [--project NAME] [--containers N] [--memory SIZE] [--dry-run]
  lxc-uictl tenant remove EMAIL (--dry-run | --confirm PROJECT)
  lxc-uictl tenant lan EMAIL (--grant [--addresses N] | --revoke) [--dry-run]
                                        let a tenant put containers on the LAN, or stop it
  lxc-uictl network lan show
  lxc-uictl network lan enable --range CIDR [--interface IF] [--gateway IP] [--dns LIST] [--dry-run]
                                        put a macvlan network on the host's LAN, and a host shim to it
  lxc-uictl network lan disable [--dry-run]
  lxc-uictl network lan up              put the host shim back (run at boot by lxc-ui-lan.service)
  lxc-uictl upgrade [--check] [--to vX.Y.Z]
  lxc-uictl version

Used by install.sh:
  lxc-uictl setup host --ssh-ports LIST --admin USER --kit-dir DIR
  lxc-uictl setup pin | setup map | setup kit
  lxc-uictl edge apply --hostname NAME --email ADDRESS     (token in CLOUDFLARE_API_TOKEN)

The official LXC UI website, with the docs: https://lxc-ui.sleek-inc.app
`

// errUsage marks a mistake in how the command was called.
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

func usagef(format string, a ...any) error { return errUsage{fmt.Sprintf(format, a...)} }

// errVerifyFailed is returned when checks failed. The report is already
// printed.
var errVerifyFailed = errors.New("verification failed")

// Main runs one command and returns the process exit code: 0 on success,
// 1 on failure, 2 on a usage error.
func (e *Env) Main(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(e.Stdout, usage)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		e.printf("%s\n", e.Version)
		return 0
	}
	if e.Euid != 0 {
		fmt.Fprintf(e.Stderr, "lxc-uictl reads and changes root-owned state. Run it as: sudo lxc-uictl %s\n", strings.Join(args, " "))
		return 2
	}
	err := e.dispatch(ctx, args)
	var u errUsage
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u):
		fmt.Fprintf(e.Stderr, "lxc-uictl: %s\n\n%s", u.msg, usage)
		return 2
	case errors.Is(err, errVerifyFailed):
		return 1
	}
	fmt.Fprintf(e.Stderr, "lxc-uictl: %v\n", err)
	return 1
}

func (e *Env) dispatch(ctx context.Context, args []string) error {
	cmd, rest := args[0], args[1:]
	sub := ""
	if len(rest) > 0 {
		sub = rest[0]
	}
	switch cmd {
	case "status":
		return e.status(ctx)
	case "verify":
		rep := e.Verify(ctx)
		rep.Print(e)
		e.saveReport(rep)
		if _, failed := rep.Counts(); failed > 0 {
			return errVerifyFailed
		}
		return nil
	case "repair":
		return e.logged("repair "+sub, e.repair(ctx, sub))
	case "tenant":
		switch sub {
		case "list":
			return e.tenantList(ctx)
		case "add":
			return e.tenantAdd(ctx, rest[1:])
		case "remove":
			return e.tenantRemove(ctx, rest[1:])
		case "lan":
			return e.tenantLAN(ctx, rest[1:])
		}
		return usagef("tenant needs list, add, remove or lan")
	case "network":
		return e.network(ctx, rest)
	case "upgrade":
		return e.upgrade(ctx, rest)
	case "setup":
		switch sub {
		case "host":
			return e.setupHost(rest[1:])
		case "pin":
			return e.setupPin()
		case "map":
			return e.setupMap()
		case "kit":
			return e.setupKit()
		}
		return usagef("setup needs host, pin, map or kit")
	case "edge":
		if sub == "apply" {
			return e.logged("edge apply", e.edgeApply(ctx, rest[1:]))
		}
		return usagef("edge needs apply")
	}
	return usagef("unknown command %q", cmd)
}

// logged appends one line to the admin log for a command that changes the
// machine. Arguments that could be secrets are never passed in.
func (e *Env) logged(command string, err error) error {
	entry := map[string]any{"time": e.Now().UTC().Format(time.RFC3339), "command": strings.TrimSpace(command), "ok": err == nil,
		"by": e.Getenv("SUDO_USER"), "version": e.Version}
	if err != nil {
		entry["error"] = err.Error()
	}
	line, _ := json.Marshal(entry)
	// Root's own log directory: the web app's user cannot write here.
	os.MkdirAll(filepath.Dir(e.P(pathAdminLog)), 0o700)
	f, ferr := os.OpenFile(e.P(pathAdminLog), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if ferr != nil {
		fmt.Fprintf(e.Stderr, "warning: could not write %s: %v\n", pathAdminLog, ferr)
		return err
	}
	f.Write(append(line, '\n'))
	f.Close()
	return err
}

// parse reads flags that may come before or after one positional argument.
func parse(fs *flag.FlagSet, args []string) (string, error) {
	fs.SetOutput(io.Discard)
	positional := ""
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", usagef("%v", err)
		}
		args = fs.Args()
		if len(args) > 0 {
			if positional != "" {
				return "", usagef("unexpected argument %q", args[0])
			}
			positional, args = args[0], args[1:]
		}
	}
	return positional, nil
}

// ids returns the uid and gid files of the web app should have. On a
// fabricated machine nothing is chowned.
func (e *Env) ids() (uid, gid int, err error) {
	if e.Root != "" && e.Root != "/" {
		return -1, -1, nil
	}
	a, err := e.account(AppUser)
	if err != nil {
		return -1, -1, err
	}
	return a.UID, a.GID, nil
}

func (e *Env) store() (tenancy.Store, error) {
	uid, gid, err := e.ids()
	return tenancy.Store{Dir: e.P(pathTenants), UID: uid, GID: gid}, err
}

func (e *Env) readMap() (map[string]string, error) {
	b, err := os.ReadFile(e.P(pathMap))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return identity.ParseTenantMap(b)
}

// writeMap replaces the tenant map: root owns it, lxcui's group may read it,
// nobody else can.
func (e *Env) writeMap(m map[string]string) error {
	_, gid, err := e.ids()
	if err != nil {
		return err
	}
	uid := -1
	if gid >= 0 {
		uid = 0
	}
	return writeFile(e.P(pathMap), identity.FormatTenantMap(m), 0o640, uid, gid)
}

// restartApp stops the web app and lets socket activation start it again.
// systemd keeps the socket open the whole time, so no request is refused.
func (e *Env) restartApp(ctx context.Context) error {
	pids, err := e.unitPIDs(AppUnit)
	if err != nil {
		return err
	}
	for _, pid := range pids {
		if err := e.Signal(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("could not stop pid %d: %w", pid, err)
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		left, err := e.unitPIDs(AppUnit)
		if err != nil {
			return err
		}
		if len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not stop within 15 seconds", AppUnit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	// The first connection makes systemd start the service again.
	for i := 0; ; i++ {
		resp, err := e.appClient().Get("http://lxc-ui/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 403 {
				return fmt.Errorf("the restarted app answered %d to a request with no token, want 403", resp.StatusCode)
			}
			return nil
		}
		if i >= 20 {
			return fmt.Errorf("the app did not come back on %s: %w", pathSocket, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
