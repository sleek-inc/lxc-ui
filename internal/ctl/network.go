package ctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/names"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

const (
	pathLAN      = "/etc/lxc-ui/lan.json"
	LANUnit      = "lxc-ui-lan.service"
	pathLANWants = "/etc/systemd/system/multi-user.target.wants"
)

// lanUnit brings the shim back at boot: the kernel forgets it on reboot.
const lanUnit = `# lxc-ui: puts back the host's macvlan shim to the LAN containers at boot.
# Written by lxc-uictl network lan enable; removed by network lan disable.
[Unit]
Description=lxc-ui LAN shim (host to macvlan containers)
Wants=network-online.target
After=network-online.target incus.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/lxc-uictl network lan up

[Install]
WantedBy=multi-user.target
`

// readLAN loads lan.json. ok is false when the LAN was never enabled.
func (e *Env) readLAN() (lan.Config, bool, error) {
	b, err := os.ReadFile(e.P(pathLAN))
	if errors.Is(err, os.ErrNotExist) {
		return lan.Config{}, false, nil
	}
	if err != nil {
		return lan.Config{}, false, err
	}
	c, err := lan.Parse(b)
	if err != nil {
		return c, true, fmt.Errorf("%s: %w", pathLAN, err)
	}
	return c, true, nil
}

func (e *Env) writeLAN(c lan.Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return writeFile(e.P(pathLAN), lan.Format(c), 0o644, -1, -1)
}

// lanKeys is the LAN slice a project should carry, or nil when it has none.
func (e *Env) lanKeys(project string) (map[string]string, error) {
	c, ok, err := e.readLAN()
	if err != nil || !ok {
		return nil, err
	}
	slice, granted := c.Tenants[project]
	if !granted {
		return nil, nil
	}
	return c.ProjectKeys(slice), nil
}

// HostNet is the host's own LAN configuration, as the kernel and the
// resolver have it now.
type HostNet struct {
	Interface string
	Address   netip.Prefix // the host's address and the LAN's prefix length
	Gateway   netip.Addr
	DNS       []netip.Addr
}

// detectNet reads the default route from procfs, the uplink's address from
// the kernel and the name servers from the resolver's files.
func (e *Env) detectNet(iface string) (HostNet, error) {
	var h HostNet
	f, err := os.Open(e.P("/proc/net/route"))
	if err != nil {
		return h, err
	}
	defer f.Close()
	best := -1
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		col := strings.Fields(sc.Text())
		if len(col) < 8 || col[1] != "00000000" || col[7] != "00000000" {
			continue
		}
		if iface != "" && col[0] != iface {
			continue
		}
		metric, _ := strconv.Atoi(col[6])
		if best >= 0 && metric >= best {
			continue
		}
		gw, err := hex.DecodeString(col[2])
		if err != nil || len(gw) != 4 {
			continue
		}
		// procfs prints the address as the kernel holds it, a u32 in
		// network byte order, formatted as a native integer.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], binary.BigEndian.Uint32(gw))
		best, h.Interface, h.Gateway = metric, col[0], netip.AddrFrom4(b)
	}
	if h.Interface == "" {
		if iface != "" {
			return h, fmt.Errorf("%s carries no IPv4 default route; pass --gateway", iface)
		}
		return h, errors.New("this host has no IPv4 default route; pass --interface and --gateway")
	}
	addrs, err := e.Addrs(h.Interface)
	if err != nil {
		return h, fmt.Errorf("addresses of %s: %w", h.Interface, err)
	}
	for _, a := range addrs {
		if a.Addr().Is4() && a.Contains(h.Gateway) {
			h.Address = a
			break
		}
	}
	if !h.Address.IsValid() {
		return h, fmt.Errorf("%s has no IPv4 address in the gateway's network", h.Interface)
	}
	h.DNS = e.nameServers()
	return h, nil
}

// nameServers prefers systemd-resolved's upstream list: /etc/resolv.conf
// there names only its own stub on 127.0.0.53, which a container on the LAN
// cannot reach.
func (e *Env) nameServers() []netip.Addr {
	for _, p := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		b, err := os.ReadFile(e.P(p))
		if err != nil {
			continue
		}
		var out []netip.Addr
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) >= 2 && f[0] == "nameserver" {
				if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() && !a.IsLoopback() {
					out = append(out, a)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func hostAddrs(iface string) ([]netip.Prefix, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	as, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ones, _ := n.Mask.Size()
				out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
	}
	return out, nil
}

func (e *Env) network(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "lan" {
		return usagef("network needs lan")
	}
	args = args[1:]
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "show":
		return e.lanShow(ctx)
	case "enable":
		return e.lanEnable(ctx, args)
	case "disable":
		return e.lanDisable(ctx, args)
	case "up":
		return e.logged("network lan up", e.lanUp())
	}
	return usagef("network lan needs show, enable, disable or up")
}

func (e *Env) lanShow(ctx context.Context) error {
	c, ok, err := e.readLAN()
	if err != nil {
		return err
	}
	if !ok {
		e.printf("The LAN is not enabled. Containers reach the network through NAT only.\nTo put containers on the LAN: lxc-uictl network lan enable --range CIDR\n")
		return nil
	}
	e.printf("%-10s %s on %s (macvlan)\n", "network", lan.Network, c.Interface)
	e.printf("%-10s %s, gateway %s, dns %s\n", "lan", c.Subnet, c.Gateway, strings.Join(c.DNS, ", "))
	e.printf("%-10s %s (host shim %s on %s)\n", "range", c.Range, c.ShimAddress(), lan.Shim)
	projects := make([]string, 0, len(c.Tenants))
	for p := range c.Tenants {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, p := range projects {
		e.printf("%-10s %-20s %s\n", "tenant", p, c.Tenants[p])
	}
	if len(projects) == 0 {
		e.printf("%-10s none yet. Grant one with: lxc-uictl tenant lan EMAIL --grant\n", "tenant")
	}
	parent, addrs, up, err := e.Links.ShimState()
	switch {
	case err != nil:
		e.printf("%-10s %s: %v\n", "shim", lan.Shim, err)
	case !up:
		e.printf("%-10s %s is MISSING. Run: lxc-uictl network lan up\n", "shim", lan.Shim)
	default:
		e.printf("%-10s %s on %s, %v\n", "shim", lan.Shim, parent, addrs)
	}
	return nil
}

func (e *Env) lanEnable(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("network lan enable", flag.ContinueOnError)
	iface := fs.String("interface", "", "")
	rng := fs.String("range", "", "")
	gateway := fs.String("gateway", "", "")
	dns := fs.String("dns", "", "")
	dryRun := fs.Bool("dry-run", false, "")
	if extra, err := parse(fs, args); err != nil {
		return err
	} else if extra != "" {
		return usagef("unexpected argument %q", extra)
	}
	old, had, err := e.readLAN()
	if err != nil {
		return fmt.Errorf("%w. Fix or remove %s first", err, pathLAN)
	}
	if *rng == "" && had {
		*rng = old.Range
	}
	if *rng == "" {
		return usagef("network lan enable needs --range CIDR: a block of LAN addresses outside the DHCP pool, such as 192.168.1.224/27")
	}
	if *iface == "" && had {
		*iface = old.Interface
	}
	h, err := e.detectNet(*iface)
	if err != nil && *gateway == "" {
		return err
	}
	if *iface == "" {
		*iface = h.Interface
	}
	if _, err := os.Stat(e.P("/sys/class/net/" + *iface + "/wireless")); err == nil {
		return fmt.Errorf("%s is a wireless interface; macvlan does not work over Wi-Fi. Use a wired uplink", *iface)
	}
	if *gateway != "" {
		g, err := netip.ParseAddr(*gateway)
		if err != nil {
			return usagef("--gateway %q is not an address", *gateway)
		}
		h.Gateway = g
		if !h.Address.IsValid() {
			addrs, _ := e.Addrs(*iface)
			for _, a := range addrs {
				if a.Addr().Is4() && a.Contains(g) {
					h.Address = a
				}
			}
		}
	}
	if !h.Address.IsValid() {
		return fmt.Errorf("%s has no IPv4 address in the gateway's network", *iface)
	}
	c := lan.Config{Interface: *iface, Subnet: h.Address.Masked().String(), HostAddress: h.Address.Addr().String(),
		Gateway: h.Gateway.String(), Range: *rng, Tenants: old.Tenants}
	if *dns != "" {
		for _, d := range strings.Split(*dns, ",") {
			c.DNS = append(c.DNS, strings.TrimSpace(d))
		}
	} else {
		for _, d := range h.DNS {
			c.DNS = append(c.DNS, d.String())
		}
		if len(c.DNS) == 0 {
			c.DNS = []string{c.Gateway}
		}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if had && old.Interface != c.Interface && len(old.Tenants) > 0 {
		return fmt.Errorf("the LAN is on %s with tenants granted; revoke them before moving it to %s", old.Interface, c.Interface)
	}
	if had && old.Range != c.Range {
		r, _ := netip.ParsePrefix(c.Range)
		for p, s := range old.Tenants {
			if q, _ := netip.ParsePrefix(s); !r.Contains(q.Addr()) || q.Bits() < r.Bits() {
				return fmt.Errorf("project %s holds %s, which the new range %s leaves out; revoke it first", p, s, r)
			}
		}
	}

	what := []string{
		fmt.Sprintf("LAN %s on %s: host %s, gateway %s, dns %s", c.Subnet, c.Interface, c.HostAddress, c.Gateway, strings.Join(c.DNS, ", ")),
		fmt.Sprintf("network %s (macvlan on %s)", lan.Network, c.Interface),
		fmt.Sprintf("host shim %s: %s/32, route %s", lan.Shim, c.ShimAddress(), c.Range),
		fmt.Sprintf("%s, so the shim comes back at boot", LANUnit),
	}
	if *dryRun {
		for _, w := range what {
			e.step("would set", w)
		}
		e.printf("\nNothing was changed. Make sure %s is outside the LAN's DHCP pool, then run the same command without --dry-run.\n", c.Range)
		return nil
	}
	err = e.lanApply(ctx, c)
	if err == nil {
		for _, w := range what {
			e.step("ok", w)
		}
		e.printf("\nContainers on the LAN take addresses from %s. Keep it out of the DHCP pool.\nGrant a tenant with: lxc-uictl tenant lan EMAIL --grant\n", c.Range)
	}
	return e.logged("network lan enable range="+c.Range+" interface="+c.Interface, err)
}

// lanApply writes the record, the Incus network, the boot unit and the shim,
// then brings every granted project's keys in line.
func (e *Env) lanApply(ctx context.Context, c lan.Config) error {
	admin := e.Admin()
	nets, err := admin.Networks(ctx)
	if err != nil {
		return fmt.Errorf("networks: %w", err)
	}
	var have *incus.Network
	for i := range nets {
		if nets[i].Name == lan.Network {
			have = &nets[i]
		}
	}
	if have != nil && (have.Type != "macvlan" || have.Config["parent"] != c.Interface) {
		if len(have.UsedBy) > 0 {
			return fmt.Errorf("network %s is a %s on %q and in use; it cannot be moved to %s", lan.Network, have.Type, have.Config["parent"], c.Interface)
		}
		if err := admin.DeleteNetwork(ctx, lan.Network); err != nil {
			return fmt.Errorf("network %s: %w", lan.Network, err)
		}
		have = nil
	}
	if have == nil {
		err := admin.CreateNetwork(ctx, incus.Network{Name: lan.Network, Type: "macvlan",
			Description: "lxc-ui: the host's LAN on " + c.Interface + ". Managed by lxc-uictl.",
			Config:      map[string]string{"parent": c.Interface}})
		if err != nil {
			return fmt.Errorf("network %s: %w", lan.Network, err)
		}
	}
	if err := e.writeLAN(c); err != nil {
		return err
	}
	if err := writeFile(e.P(filepath.Join(pathUnits, LANUnit)), []byte(lanUnit), 0o644, -1, -1); err != nil {
		return err
	}
	link := e.P(filepath.Join(pathLANWants, LANUnit))
	os.MkdirAll(filepath.Dir(link), 0o755)
	if _, err := os.Lstat(link); err != nil {
		if err := os.Symlink(filepath.Join(pathUnits, LANUnit), link); err != nil {
			return err
		}
	}
	if err := e.lanUp(); err != nil {
		return err
	}
	return e.ensureProjects(ctx, c.Tenants)
}

// lanUp puts the shim in place from the record. The boot unit runs it.
func (e *Env) lanUp() error {
	c, ok, err := e.readLAN()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the LAN is not enabled")
	}
	r, _ := netip.ParsePrefix(c.Range)
	return e.Links.ShimUp(ShimSpec{Parent: c.Interface, Address: c.ShimAddress(), Route: r})
}

func (e *Env) lanDisable(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("network lan disable", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "")
	if extra, err := parse(fs, args); err != nil {
		return err
	} else if extra != "" {
		return usagef("unexpected argument %q", extra)
	}
	c, ok, err := e.readLAN()
	if err != nil {
		return err
	}
	if !ok {
		e.step("ok", "the LAN is not enabled")
		return nil
	}
	if len(c.Tenants) > 0 {
		ps := make([]string, 0, len(c.Tenants))
		for p := range c.Tenants {
			ps = append(ps, p)
		}
		sort.Strings(ps)
		return fmt.Errorf("projects %s still have LAN access. Revoke each with: lxc-uictl tenant lan EMAIL --revoke", strings.Join(ps, ", "))
	}
	if *dryRun {
		e.step("would delete", fmt.Sprintf("network %s, host shim %s, %s and %s", lan.Network, lan.Shim, LANUnit, pathLAN))
		return nil
	}
	err = func() error {
		if err := e.Admin().DeleteNetwork(ctx, lan.Network); err != nil && !incus.IsNotFound(err) {
			return fmt.Errorf("network %s: %w", lan.Network, err)
		}
		e.step("ok", "deleted network "+lan.Network)
		if err := e.Links.ShimDown(); err != nil {
			return fmt.Errorf("host shim %s: %w", lan.Shim, err)
		}
		e.step("ok", "removed host shim "+lan.Shim)
		os.Remove(e.P(filepath.Join(pathLANWants, LANUnit)))
		os.Remove(e.P(filepath.Join(pathUnits, LANUnit)))
		if err := os.Remove(e.P(pathLAN)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		e.step("ok", "removed "+LANUnit+" and "+pathLAN)
		return nil
	}()
	return e.logged("network lan disable", err)
}

// ensureProjects re-applies the tenant policy, LAN keys included, to the
// given projects.
func (e *Env) ensureProjects(ctx context.Context, projects map[string]string) error {
	ps := make([]string, 0, len(projects))
	for p := range projects {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	var errs []error
	for _, p := range ps {
		keys, err := e.lanKeys(p)
		if err != nil {
			return err
		}
		if err := e.ensureProject(ctx, p, keys); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ensureProject applies the tenant policy to one project with the LAN keys
// given, whatever lan.json says.
func (e *Env) ensureProject(ctx context.Context, project string, keys map[string]string) error {
	st, err := e.store()
	if err != nil {
		return err
	}
	if _, err := tenancy.Ensure(ctx, e.Admin(), st, tenancy.Spec{Project: project, LAN: keys}, false); err != nil {
		return fmt.Errorf("project %s: %w", project, err)
	}
	return nil
}

// tenantLAN grants or revokes one tenant's LAN access.
func (e *Env) tenantLAN(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tenant lan", flag.ContinueOnError)
	grant := fs.Bool("grant", false, "")
	revoke := fs.Bool("revoke", false, "")
	size := fs.Int("addresses", lan.DefaultSlice, "")
	dryRun := fs.Bool("dry-run", false, "")
	raw, err := parse(fs, args)
	if err != nil {
		return err
	}
	if raw == "" || *grant == *revoke {
		return usagef("tenant lan needs an email address and one of --grant or --revoke")
	}
	email, err := names.NormalizeEmail(raw)
	if err != nil {
		return usagef("%q is not an email address this tool accepts", raw)
	}
	m, err := e.readMap()
	if err != nil {
		return err
	}
	project, ok := m[email]
	if !ok {
		return fmt.Errorf("%s is not a tenant. See: lxc-uictl tenant list", email)
	}
	c, enabled, err := e.readLAN()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("the LAN is not enabled. Enable it first: lxc-uictl network lan enable --range CIDR")
	}
	if c.Tenants == nil {
		c.Tenants = map[string]string{}
	}
	if *grant {
		slice, had := c.Tenants[project]
		if !had {
			p, err := c.Allocate(*size)
			if err != nil {
				return err
			}
			slice = p.String()
		}
		if *dryRun {
			e.step("would grant", fmt.Sprintf("project %s: %s on %s", project, slice, lan.Network))
			return nil
		}
		c.Tenants[project] = slice
		if err := c.Validate(); err != nil {
			return err
		}
		// The engine first, the record second: lan.json must never hold a
		// grant the engine refused.
		err := e.ensureProject(ctx, project, c.ProjectKeys(slice))
		if err == nil && !had {
			if err = e.writeLAN(c); err != nil {
				// Unrecorded, the slice could be handed out twice. Take
				// the keys back off the project.
				if rerr := e.ensureProject(ctx, project, nil); rerr != nil {
					err = errors.Join(err, fmt.Errorf("and the project still holds %s, which %s does not record: %w. Run: lxc-uictl repair", slice, pathLAN, rerr))
				}
			}
		}
		if err == nil {
			e.step("ok", fmt.Sprintf("project %s may attach containers to %s, addresses %s", project, lan.Network, slice))
			if q, _ := netip.ParsePrefix(slice); q.Contains(c.ShimAddress()) {
				e.printf("              The host's shim takes %s, so %d of them are free for containers.\n", c.ShimAddress(), c.Usable(q))
			}
			e.printf("              Its containers are on the LAN itself: they can reach every device there,\n")
			e.printf("              and the host's tenant firewall and address filters do not apply to them.\n")
		}
		return e.logged("tenant lan "+email+" grant "+slice, err)
	}
	slice, had := c.Tenants[project]
	if !had {
		e.step("ok", "project "+project+" has no LAN access")
		return nil
	}
	list, err := e.Admin().Instances(ctx, project)
	if err != nil {
		return err
	}
	var on []string
	for _, in := range list {
		for _, dev := range in.ExpandedDevices {
			if dev["type"] == "nic" && dev["network"] == lan.Network {
				on = append(on, in.Name)
				break
			}
		}
	}
	if len(on) > 0 {
		return fmt.Errorf("project %s has containers on the LAN: %s. Delete them first", project, strings.Join(on, ", "))
	}
	if *dryRun {
		e.step("would revoke", fmt.Sprintf("project %s: %s on %s", project, slice, lan.Network))
		return nil
	}
	// The engine first: until it has taken the keys away, the record keeps
	// the slice, so it cannot be handed to another tenant.
	err = e.ensureProject(ctx, project, nil)
	if err == nil {
		delete(c.Tenants, project)
		err = e.writeLAN(c)
	}
	if err == nil {
		e.step("ok", fmt.Sprintf("project %s can no longer reach %s; %s is free again", project, lan.Network, slice))
	}
	return e.logged("tenant lan "+email+" revoke", err)
}
