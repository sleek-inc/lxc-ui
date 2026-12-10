package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/tenancy"
)

// grantLAN does what `lxc-uictl tenant lan alice --grant` does to the engine.
func (w *world) grantLAN(project, slice string) {
	w.t.Helper()
	admin := w.d.Admin()
	if err := admin.CreateNetwork(context.Background(), incus.Network{Name: lan.Network, Type: "macvlan",
		Config: map[string]string{"parent": "enp1s0"}}); err != nil && !incus.IsConflict(err) {
		w.t.Fatal(err)
	}
	c := lan.Config{Interface: "enp1s0", Subnet: "192.168.1.0/24", HostAddress: "192.168.1.10", Gateway: "192.168.1.1",
		DNS: []string{"192.168.1.1"}, Range: "192.168.1.224/27"}
	pr, err := admin.Project(context.Background(), project)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := admin.UpdateProjectConfig(context.Background(), project, tenancy.Policy(pr.Config["restricted.networks.access"], c.ProjectKeys(slice))); err != nil {
		w.t.Fatal(err)
	}
}

func TestLaunchFormWithoutLANIsUnchanged(t *testing.T) {
	w := newWorld(t)
	form := w.get(alice, "/p/alice/instances/new")
	has(t, form, `<input type="hidden" name="network" value="nat">`)
	lacks(t, form, `name="address"`, "lxcui-lan")
	p := "/p/alice/instances/new"
	got := w.post(alice, p, p, "name", "web-01", "image", "debian/13", "memory", "536870912", "network", "lan-dhcp")
	if got.code != http.StatusUnprocessableEntity || w.d.InstanceNames("alice") != nil {
		t.Fatalf("a tenant without LAN access launched onto it: %d %v", got.code, w.d.InstanceNames("alice"))
	}
	has(t, got, "not one this console offers")
}

func TestLaunchOnTheLAN(t *testing.T) {
	w := newWorld(t)
	w.grantLAN("alice", "192.168.1.224/28")
	p := "/p/alice/instances/new"
	form := w.get(alice, p)
	// A fixed address is the default, prefilled with the first free one:
	// .224 is the host's shim.
	has(t, form, `<option value="lan-static" selected>LAN, fixed address</option>`, `<option value="lan-dhcp">`, `<option value="nat">Private, behind NAT</option>`,
		`name="address" value="192.168.1.225"`, `This project's LAN addresses are 192.168.1.224/28.`, `prefix /24, gateway 192.168.1.1 and DNS 192.168.1.1`,
		`<code>incus launch images:debian/13/cloud web-01 --project alice -c limits.memory=1GiB --network lxcui-lan -c cloud-init.network-config=…</code>`)

	got := w.post(alice, p, p, "name", "web-01", "image", "debian/13", "memory", "536870912", "network", "lan-static", "address", "192.168.1.225")
	if got.code != http.StatusSeeOther {
		t.Fatalf("static launch = %d\n%s", got.code, got.body)
	}
	cfg, devs := w.d.InstanceSpec("alice", "web-01")
	if devs["eth0"]["network"] != lan.Network || cfg[incus.KeyLANAddress] != "192.168.1.225" ||
		!strings.Contains(cfg[incus.KeyNetworkConfig], "addresses: [192.168.1.225/24]") ||
		cfg["image.description"] != "debian/13/cloud (fake)" || cfg[incus.KeyImage] != "debian/13" || cfg[incus.KeyUserData] != "" {
		t.Fatalf("static launch made config %v devices %v", cfg, devs)
	}
	has(t, w.get(alice, "/p/alice/instances/web-01"), `192.168.1.225`)

	// The next form offers the next address; a taken or foreign one is refused.
	has(t, w.get(alice, p), `name="address" value="192.168.1.226"`)
	for addr, want := range map[string]string{
		"192.168.1.225":  "192.168.1.225 is already used by another instance.",
		"192.168.1.224":  "taken by the host or the gateway",
		"192.168.1.240":  "outside this project&#39;s LAN addresses, 192.168.1.224/28",
		"192.168.1.1/24": "is not an IPv4 address",
		"":               "is not an IPv4 address",
	} {
		got := w.post(alice, p, p, "name", "web-02", "image", "debian/13", "memory", "536870912", "network", "lan-static", "address", addr)
		if got.code != http.StatusUnprocessableEntity {
			t.Errorf("address %q: %d", addr, got.code)
		}
		has(t, got, want, `aria-describedby="address-error"`)
	}

	// DHCP from the LAN: the plain image, the LAN NIC, no cloud-init.
	got = w.post(alice, p, p, "name", "web-02", "image", "alpine/3.22", "memory", "536870912", "network", "lan-dhcp", "address", "ignored")
	if got.code != http.StatusSeeOther {
		t.Fatalf("dhcp launch = %d\n%s", got.code, got.body)
	}
	cfg, devs = w.d.InstanceSpec("alice", "web-02")
	if devs["eth0"]["network"] != lan.Network || cfg[incus.KeyNetworkConfig] != "" || cfg["image.description"] != "alpine/3.22 (fake)" {
		t.Fatalf("dhcp launch made config %v devices %v", cfg, devs)
	}

	// NAT: the profile's bridge, as before.
	got = w.post(alice, p, p, "name", "web-03", "image", "debian/13", "memory", "536870912", "network", "nat")
	if got.code != http.StatusSeeOther {
		t.Fatalf("nat launch = %d\n%s", got.code, got.body)
	}
	if _, devs = w.d.InstanceSpec("alice", "web-03"); len(devs) != 0 {
		t.Fatalf("nat launch added devices %v", devs)
	}

	// bob was never granted, so bob's form has no LAN choice.
	lacks(t, w.get(bob, "/p/bob/instances/new"), "lan-static")
}

func TestStaticAddressValuesCannotInjectYAML(t *testing.T) {
	w := newWorld(t)
	w.grantLAN("alice", "192.168.1.224/28")
	p := "/p/alice/instances/new"
	got := w.post(alice, p, p, "name", "web-01", "image", "debian/13", "memory", "536870912", "network", "lan-static",
		"address", "192.168.1.230]\n    gateway4: 10.0.0.1 #")
	if got.code != http.StatusUnprocessableEntity || w.d.InstanceNames("alice") != nil {
		t.Fatalf("an address with YAML in it was accepted: %d", got.code)
	}
}

// Alpine's cloud-init drops the name servers in the network configuration, so
// a fixed address on Alpine also gets them as user data.
func TestFixedAddressOnAlpineAlsoSetsNameServers(t *testing.T) {
	w := newWorld(t)
	w.grantLAN("alice", "192.168.1.224/28")
	p := "/p/alice/instances/new"
	got := w.post(alice, p, p, "name", "web-01", "image", "alpine/3.22", "memory", "536870912", "network", "lan-static", "address", "192.168.1.225")
	if got.code != http.StatusSeeOther {
		t.Fatalf("static launch = %d\n%s", got.code, got.body)
	}
	cfg, _ := w.d.InstanceSpec("alice", "web-01")
	if cfg["image.description"] != "alpine/3.22/cloud (fake)" || !strings.Contains(cfg[incus.KeyNetworkConfig], "addresses: [192.168.1.225/24]") ||
		!strings.Contains(cfg[incus.KeyUserData], "nameservers: [192.168.1.1]") {
		t.Fatalf("alpine static launch made config %v", cfg)
	}
	if got := launchCommand(launchInput{Name: "web-01", Image: "alpine/3.22", Net: netStatic, Memory: 1 << 30}, "alice"); !strings.HasSuffix(got,
		"-c cloud-init.network-config=… -c cloud-init.user-data=…") {
		t.Fatalf("command = %q", got)
	}
}
