package ctl

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/incus/incusfake"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

// fakeLinks records what lxc-uictl asked of the kernel.
type fakeLinks struct {
	up    *ShimSpec
	downs int
}

func (f *fakeLinks) ShimUp(s ShimSpec) error { f.up = &s; return nil }
func (f *fakeLinks) ShimDown() error         { f.up = nil; f.downs++; return nil }
func (f *fakeLinks) ShimState() (string, []netip.Prefix, bool, error) {
	if f.up == nil {
		return "", nil, false, nil
	}
	return f.up.Parent, []netip.Prefix{netip.PrefixFrom(f.up.Address, 32)}, true, nil
}

// onLAN gives the fabricated host an uplink enp1s0 at 192.168.1.10/24 with
// a default route through 192.168.1.1, and systemd-resolved's files.
func onLAN(m *machine) *fakeLinks {
	m.write("/proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"lxt1\t00570A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"+
		"enp1s0\t00000000\t"+procHex("192.168.1.1")+"\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
		"enp1s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n", 0o644)
	m.write("/etc/resolv.conf", "nameserver 127.0.0.53\n", 0o644)
	m.write("/run/systemd/resolve/resolv.conf", "nameserver 192.168.1.1\nnameserver 9.9.9.9\nnameserver ::1\n", 0o644)
	links := &fakeLinks{}
	m.e.Links = links
	m.e.Addrs = func(iface string) ([]netip.Prefix, error) {
		if iface != "enp1s0" {
			return nil, os.ErrNotExist
		}
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24"), netip.MustParsePrefix("fe80::1/64")}, nil
	}
	return links
}

// procHex formats an IPv4 address the way /proc/net/route does on this
// machine.
func procHex(s string) string {
	a := netip.MustParseAddr(s).As4()
	if nativeLittleEndian {
		a = [4]byte{a[3], a[2], a[1], a[0]}
	}
	return strings.ToUpper(netipHex(a))
}

func netipHex(a [4]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 8)
	for _, b := range a {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

func TestLANEnableGrantRevokeDisable(t *testing.T) {
	m := newMachine(t)
	links := onLAN(m)

	code, out := m.run("network", "lan", "enable")
	if code != 2 || !strings.Contains(out, "needs --range") {
		t.Fatalf("enable without a range: %d\n%s", code, out)
	}
	code, out = m.run("network", "lan", "enable", "--range", "192.168.1.0/24")
	if code != 1 || !strings.Contains(out, "whole LAN") {
		t.Fatalf("enable with the whole LAN: %d\n%s", code, out)
	}
	code, out = m.run("network", "lan", "enable", "--range", "192.168.1.224/27", "--dry-run")
	if code != 0 || !strings.Contains(out, "would set     LAN 192.168.1.0/24 on enp1s0: host 192.168.1.10, gateway 192.168.1.1, dns 192.168.1.1, 9.9.9.9") {
		t.Fatalf("dry run: %d\n%s", code, out)
	}
	if _, err := os.Stat(m.path(pathLAN)); err == nil || links.up != nil {
		t.Fatal("dry run changed the machine")
	}

	code, out = m.run("network", "lan", "enable", "--range", "192.168.1.224/27")
	if code != 0 {
		t.Fatalf("enable: %d\n%s", code, out)
	}
	wantOut(t, out, "ok            network lxcui-lan (macvlan on enp1s0)", "ok            host shim lxcui-shim: 192.168.1.224/32, route 192.168.1.224/27")
	if links.up == nil || links.up.Parent != "enp1s0" || links.up.Address.String() != "192.168.1.224" || links.up.Route.String() != "192.168.1.224/27" {
		t.Fatalf("shim = %+v", links.up)
	}
	nets, _ := m.d.Admin().Networks(ctx)
	found := false
	for _, n := range nets {
		found = found || (n.Name == lan.Network && n.Type == "macvlan" && n.Config["parent"] == "enp1s0")
	}
	if !found {
		t.Fatalf("no macvlan network: %+v", nets)
	}
	if unit := m.read(pathUnits + "/" + LANUnit); !strings.Contains(unit, "ExecStart=/usr/local/sbin/lxc-uictl network lan up") {
		t.Fatalf("boot unit = %q", unit)
	}
	if target, err := os.Readlink(m.path(pathLANWants + "/" + LANUnit)); err != nil || target != pathUnits+"/"+LANUnit {
		t.Fatalf("unit not enabled: %q %v", target, err)
	}
	// Enabling twice changes nothing and keeps working.
	if code, out := m.run("network", "lan", "enable", "--range", "192.168.1.224/27"); code != 0 {
		t.Fatalf("second enable: %d\n%s", code, out)
	}
	if rep := m.e.Verify(ctx); len(failed(rep)) != 0 {
		t.Fatalf("verify with the LAN on and nobody granted: %v", failed(rep))
	}

	// Grant alice a slice.
	code, out = m.run("tenant", "lan", aliceEmail, "--grant")
	if code != 0 || !strings.Contains(out, "project alice may attach containers to lxcui-lan, addresses 192.168.1.240/28") {
		t.Fatalf("grant: %d\n%s", code, out)
	}
	p, _ := m.d.Admin().Project(ctx, "alice")
	if p.Config[lan.KeyRange] != "192.168.1.240/28" || p.Config[lan.KeyGateway] != "192.168.1.1" ||
		p.Config[lan.KeyDNS] != "192.168.1.1,9.9.9.9" || !strings.HasSuffix(p.Config["restricted.networks.access"], ",lxcui-lan") {
		t.Fatalf("alice's project = %v", p.Config)
	}
	if rep := m.e.Verify(ctx); len(failed(rep)) != 0 {
		t.Fatalf("verify after grant: %v", failed(rep))
	}
	code, out = m.run("network", "lan", "show")
	if code != 0 || !strings.Contains(out, "alice                192.168.1.240/28") || !strings.Contains(out, "lxcui-shim on enp1s0") {
		t.Fatalf("show: %d\n%s", code, out)
	}
	// Repair keeps the grant; it does not strip it.
	if code, out := m.run("repair", "tenancy"); code != 0 {
		t.Fatalf("repair: %d\n%s", code, out)
	}
	if p, _ := m.d.Admin().Project(ctx, "alice"); p.Config[lan.KeyRange] == "" {
		t.Fatal("repair dropped alice's LAN access")
	}

	// LAN access nobody granted is a verify failure.
	m.addTenant("bob@example.com", "bob")
	pb, _ := m.d.Admin().Project(ctx, "bob")
	m.d.SetProjectConfig("bob", "restricted.networks.access", pb.Config["restricted.networks.access"]+",lxcui-lan")
	if f := failed(m.e.Verify(ctx)); !strings.Contains(f["Every tenant project has restricted=true"], "bob") {
		t.Fatalf("ungranted LAN access passed verify: %v", f)
	}
	m.run("repair", "tenancy")
	if f := failed(m.e.Verify(ctx)); len(f) != 0 {
		t.Fatalf("after repair: %v", f)
	}

	// Disable refuses while alice holds a slice.
	if code, out := m.run("network", "lan", "disable"); code != 1 || !strings.Contains(out, "alice") {
		t.Fatalf("disable with a grant: %d\n%s", code, out)
	}
	code, out = m.run("tenant", "lan", aliceEmail, "--revoke")
	if code != 0 || !strings.Contains(out, "192.168.1.240/28 is free again") {
		t.Fatalf("revoke: %d\n%s", code, out)
	}
	p, _ = m.d.Admin().Project(ctx, "alice")
	if bad := tenancy.CheckPolicy(p, nil); len(bad) != 0 || p.Config[lan.KeyRange] != "" {
		t.Fatalf("after revoke: %v %v", bad, p.Config)
	}
	code, out = m.run("network", "lan", "disable")
	if code != 0 || links.up != nil {
		t.Fatalf("disable: %d %+v\n%s", code, links.up, out)
	}
	for _, f := range []string{pathLAN, pathUnits + "/" + LANUnit, pathLANWants + "/" + LANUnit} {
		if _, err := os.Lstat(m.path(f)); err == nil {
			t.Errorf("%s left behind", f)
		}
	}
}

func TestLANRefusesWifiAndMissingRoute(t *testing.T) {
	m := newMachine(t)
	onLAN(m)
	m.write("/sys/class/net/enp1s0/wireless/.keep", "", 0o644)
	if code, out := m.run("network", "lan", "enable", "--range", "192.168.1.224/27"); code != 1 || !strings.Contains(out, "Wi-Fi") {
		t.Fatalf("wifi: %d\n%s", code, out)
	}
	m.write("/proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n", 0o644)
	if code, out := m.run("network", "lan", "enable", "--range", "192.168.1.224/27"); code != 1 || !strings.Contains(out, "no IPv4 default route") {
		t.Fatalf("no route: %d\n%s", code, out)
	}
	if code, out := m.run("tenant", "lan", aliceEmail, "--grant"); code != 1 || !strings.Contains(out, "not enabled") {
		t.Fatalf("grant with no LAN: %d\n%s", code, out)
	}
}

func TestRemovingATenantFreesItsSlice(t *testing.T) {
	m := newMachine(t)
	onLAN(m)
	if code, out := m.run("network", "lan", "enable", "--range", "192.168.1.224/27"); code != 0 {
		t.Fatalf("enable: %d\n%s", code, out)
	}
	if code, out := m.run("tenant", "lan", aliceEmail, "--grant", "--addresses", "8"); code != 0 {
		t.Fatalf("grant: %d\n%s", code, out)
	}
	if code, out := m.run("tenant", "remove", aliceEmail, "--confirm", "alice"); code != 0 {
		t.Fatalf("remove: %d\n%s", code, out)
	}
	c, _, err := m.e.readLAN()
	if err != nil || len(c.Tenants) != 0 {
		t.Fatalf("slice not freed: %+v %v", c.Tenants, err)
	}
}

// The engine is asked first. A grant it refuses leaves lan.json as it was,
// and a revoke it refuses keeps the slice recorded, so it is not handed out
// again while the project still holds it.
func TestLANRecordFollowsTheEngine(t *testing.T) {
	m := newMachine(t)
	onLAN(m)
	if code, out := m.run("network", "lan", "enable", "--range", "192.168.1.208/29"); code != 0 {
		t.Fatalf("enable: %d\n%s", code, out)
	}
	m.d.SetFaults(incusfake.Faults{RefuseProjectPut: true})
	// alice's project needs a change for the grant, so the engine is asked.
	if code, out := m.run("tenant", "lan", aliceEmail, "--grant", "--addresses", "4"); code != 1 {
		t.Fatalf("grant the engine refused: %d\n%s", code, out)
	}
	if c, _, _ := m.e.readLAN(); len(c.Tenants) != 0 {
		t.Fatalf("lan.json records a grant the engine refused: %v", c.Tenants)
	}
	m.d.SetFaults(incusfake.Faults{})
	code, out := m.run("tenant", "lan", aliceEmail, "--grant", "--addresses", "4")
	if code != 0 || !strings.Contains(out, "addresses 192.168.1.212/30") || strings.Contains(out, "shim takes") {
		t.Fatalf("grant: %d\n%s", code, out)
	}
	m.d.SetFaults(incusfake.Faults{RefuseProjectPut: true})
	if code, out := m.run("tenant", "lan", aliceEmail, "--revoke"); code != 1 {
		t.Fatalf("revoke the engine refused: %d\n%s", code, out)
	}
	if c, _, _ := m.e.readLAN(); c.Tenants["alice"] != "192.168.1.212/30" {
		t.Fatalf("lan.json dropped a slice the project still holds: %v", c.Tenants)
	}
	m.d.SetFaults(incusfake.Faults{})
	if code, out := m.run("tenant", "lan", aliceEmail, "--revoke"); code != 0 {
		t.Fatalf("revoke: %d\n%s", code, out)
	}
	// With the other /30 taken, the shim's /30 is the one left, and the
	// operator is told it holds three addresses.
	m.addTenant("bob@example.com", "bob")
	m.run("tenant", "lan", "bob@example.com", "--grant", "--addresses", "4")
	code, out = m.run("tenant", "lan", aliceEmail, "--grant", "--addresses", "4")
	if code != 0 || !strings.Contains(out, "addresses 192.168.1.208/30") || !strings.Contains(out, "shim takes 192.168.1.208, so 3 of them are free") {
		t.Fatalf("grant of the shim's slice: %d\n%s", code, out)
	}
}
