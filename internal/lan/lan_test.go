package lan

import (
	"net/netip"
	"strings"
	"testing"
)

func good() Config {
	return Config{Interface: "enp1s0", Subnet: "192.168.1.0/24", HostAddress: "192.168.1.10", Gateway: "192.168.1.1",
		DNS: []string{"192.168.1.1", "1.1.1.1"}, Range: "192.168.1.224/27", Tenants: map[string]string{}}
}

func TestValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatalf("a sound record: %v", err)
	}
	cases := map[string]func(*Config){
		"range outside the LAN":      func(c *Config) { c.Range = "10.0.0.0/27" },
		"range is the whole LAN":     func(c *Config) { c.Range = "192.168.1.0/24" },
		"range holds the host":       func(c *Config) { c.Range = "192.168.1.0/28" },
		"range holds the gateway":    func(c *Config) { c.HostAddress = "192.168.1.100"; c.Range = "192.168.1.0/28" },
		"range not a network":        func(c *Config) { c.Range = "192.168.1.225/27" },
		"range too small":            func(c *Config) { c.Range = "192.168.1.224/30" },
		"gateway off the LAN":        func(c *Config) { c.Gateway = "10.0.0.1" },
		"no name server":             func(c *Config) { c.DNS = nil },
		"IPv6 name server":           func(c *Config) { c.DNS = []string{"::1"} },
		"interface with a slash":     func(c *Config) { c.Interface = "../eth0" },
		"slice outside the range":    func(c *Config) { c.Tenants["alice"] = "192.168.1.0/28" },
		"slices overlap":             func(c *Config) { c.Tenants["alice"] = "192.168.1.224/28"; c.Tenants["bob"] = "192.168.1.232/29" },
		"slice wider than the range": func(c *Config) { c.Tenants["alice"] = "192.168.1.0/24" },
	}
	for name, mut := range cases {
		c := good()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRoundTrip(t *testing.T) {
	c := good()
	c.Tenants["alice"] = "192.168.1.240/28"
	back, err := Parse(Format(c))
	if err != nil || back.Tenants["alice"] != "192.168.1.240/28" || back.Range != c.Range {
		t.Fatalf("round trip: %+v, %v", back, err)
	}
	if _, err := Parse([]byte(`{"interface":"eth0"}`)); err == nil {
		t.Fatal("an incomplete record parsed")
	}
}

func TestAllocate(t *testing.T) {
	c := good() // range 192.168.1.224/27; the shim takes .224
	p, err := c.Allocate(16)
	if err != nil || p.String() != "192.168.1.240/28" {
		t.Fatalf("first slice = %v, %v; want the /28 without the shim", p, err)
	}
	c.Tenants["alice"] = p.String()
	p, err = c.Allocate(8)
	if err != nil || p.String() != "192.168.1.232/29" {
		t.Fatalf("second slice = %v, %v", p, err)
	}
	c.Tenants["bob"] = p.String()
	p, err = c.Allocate(8)
	if err != nil || p.String() != "192.168.1.224/29" {
		t.Fatalf("third slice = %v, %v; want the shim's slice once nothing else is free", p, err)
	}
	if c.Usable(p) != 7 || c.Usable(netip.MustParsePrefix("192.168.1.232/29")) != 8 {
		t.Fatalf("Usable = %d, %d; want 7 and 8", c.Usable(p), c.Usable(netip.MustParsePrefix("192.168.1.232/29")))
	}
	c.Tenants["carol"] = p.String()
	if _, err := c.Allocate(4); err == nil {
		t.Fatal("a full range handed out another slice")
	}
	// Found on a test host: a /29 range, four addresses asked for. The first
	// /30 holds the shim and left three for containers.
	c = good()
	c.Range = "192.168.1.208/29"
	if p, err := c.Allocate(4); err != nil || p.String() != "192.168.1.212/30" || c.Usable(p) != 4 {
		t.Fatalf("slice = %v, %v; want 192.168.1.212/30 with 4 usable", p, err)
	}
	for _, n := range []int{0, 3, 12, 64} {
		if _, err := good().Allocate(n); err == nil {
			t.Errorf("Allocate(%d) succeeded", n)
		}
	}
}

func grantFor(t *testing.T, slice string) Grant {
	t.Helper()
	g, ok := FromProject(good().ProjectKeys(slice))
	if !ok {
		t.Fatal("ProjectKeys does not read back")
	}
	return g
}

func TestGrantChecksAddresses(t *testing.T) {
	g := grantFor(t, "192.168.1.224/28")
	used := map[string]bool{"192.168.1.226": true}
	// .224 is the host's shim, .225 is free.
	if a := g.Next(used); a != netip.MustParseAddr("192.168.1.225") {
		t.Fatalf("Next = %v", a)
	}
	if err := g.Check("192.168.1.230", used); err != nil {
		t.Fatalf("a free address: %v", err)
	}
	for addr, want := range map[string]string{
		"192.168.1.224":    "taken by the host",
		"192.168.1.226":    "already used",
		"192.168.1.240":    "outside this project's LAN addresses",
		"192.168.1.1":      "outside",
		"hello":            "not an IPv4 address",
		"::1":              "not an IPv4 address",
		"192.168.1.230/24": "not an IPv4 address",
	} {
		err := g.Check(addr, used)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want %q", addr, err, want)
		}
	}
	if _, ok := FromProject(map[string]string{KeyRange: "192.168.1.224/28"}); ok {
		t.Error("a grant without gateway and DNS was accepted")
	}
	if _, ok := FromProject(map[string]string{}); ok {
		t.Error("no keys, yet a grant")
	}
}

func TestBroadcastIsRefused(t *testing.T) {
	c := good()
	c.Range = "192.168.1.240/28"
	g, _ := FromProject(c.ProjectKeys("192.168.1.240/28"))
	if err := g.Check("192.168.1.255", nil); err == nil || !strings.Contains(err.Error(), "broadcast") {
		t.Fatalf("broadcast = %v", err)
	}
}

func TestNetworkConfig(t *testing.T) {
	g := grantFor(t, "192.168.1.224/28")
	got := g.NetworkConfig(netip.MustParseAddr("192.168.1.225"))
	for _, want := range []string{"version: 2", "eth0:", "dhcp4: false", "addresses: [192.168.1.225/24]", "to: 0.0.0.0/0", "via: 192.168.1.1",
		"addresses: [1.1.1.1, 192.168.1.1]"} {
		if !strings.Contains(got, want) {
			t.Errorf("network config lacks %q:\n%s", want, got)
		}
	}
	// Debian 13's cloud-init, among others, refuses "default" as an address.
	if strings.Contains(got, "default") {
		t.Errorf("network config names the default route as \"default\":\n%s", got)
	}
}

func TestUserDataOnlyForAlpine(t *testing.T) {
	g := grantFor(t, "192.168.1.224/28")
	got := g.UserData("alpine/3.25")
	for _, want := range []string{"#cloud-config\n", "manage_resolv_conf: true", "nameservers: [1.1.1.1, 192.168.1.1]"} {
		if !strings.Contains(got, want) {
			t.Errorf("user data lacks %q:\n%s", want, got)
		}
	}
	for _, image := range []string{"debian/13", "ubuntu/24.04", "fedora/45", "archlinux", "rockylinux/10", "almalinux/10", "opensuse/16.1"} {
		if got := g.UserData(image); got != "" {
			t.Errorf("%s got user data:\n%s", image, got)
		}
	}
}
