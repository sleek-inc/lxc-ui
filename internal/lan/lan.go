// Package lan is the host's LAN as lxc-ui offers it to tenants: one Incus
// macvlan network on the host's uplink, a block of LAN addresses set aside
// for containers, and a slice of that block for each tenant the operator lets
// onto the LAN.
//
// The operator's record is /etc/lxc-ui/lan.json, which only root can write.
// lxc-uictl mirrors each tenant's slice into that tenant's project config
// under user.lxcui.lan.*, where the web app reads it with the tenant's own
// certificate. The web app never learns more than its own slice.
package lan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	// Network is the Incus macvlan network on the host's uplink.
	Network = "lxcui-lan"
	// Shim is the host's own macvlan interface on the same uplink. A host
	// cannot talk to its macvlan containers through the uplink itself; the
	// shim, with a route to the container block, lets it.
	Shim = "lxcui-shim"

	// Keys of a tenant project's config that carry its LAN slice.
	KeyRange    = "user.lxcui.lan.range"    // the tenant's slice, e.g. 192.168.1.240/28
	KeySubnet   = "user.lxcui.lan.subnet"   // the LAN, e.g. 192.168.1.0/24
	KeyGateway  = "user.lxcui.lan.gateway"  // the LAN's router
	KeyDNS      = "user.lxcui.lan.dns"      // comma-separated name servers
	KeyReserved = "user.lxcui.lan.reserved" // comma-separated addresses no container may take

	// KeyAddress is set on an instance launched with a static LAN address.
	KeyAddress = "user.lxcui.lan.address"

	// DefaultSlice is how many addresses a tenant gets unless told otherwise.
	DefaultSlice = 16
)

// Config is the operator's record of the LAN, as lan.json holds it.
type Config struct {
	// Interface is the host's uplink the macvlan network sits on.
	Interface string `json:"interface"`
	// Subnet is the LAN, as the host's address on Interface gives it.
	Subnet string `json:"subnet"`
	// HostAddress is the host's own address on the LAN.
	HostAddress string   `json:"host_address"`
	Gateway     string   `json:"gateway"`
	DNS         []string `json:"dns"`
	// Range is the block of LAN addresses set aside for containers. It must
	// lie outside the LAN's DHCP pool; lxc-ui cannot see the pool and
	// trusts the operator on this.
	Range string `json:"range"`
	// Tenants maps a project to its slice of Range.
	Tenants map[string]string `json:"tenants"`
}

// ShimAddress is the address the host's shim takes: the first of Range.
func (c Config) ShimAddress() netip.Addr {
	r, err := netip.ParsePrefix(c.Range)
	if err != nil {
		return netip.Addr{}
	}
	return r.Masked().Addr()
}

// Reserved is every address in the LAN no container may take.
func (c Config) Reserved() []string {
	var out []string
	for _, s := range []string{c.Gateway, c.HostAddress, c.ShimAddress().String()} {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.String())
		}
	}
	return out
}

// Validate reports the first thing wrong with a record.
func (c Config) Validate() error {
	if c.Interface == "" || strings.ContainsAny(c.Interface, "/ \t\n") || len(c.Interface) > 15 {
		return fmt.Errorf("interface %q is not an interface name", c.Interface)
	}
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !subnet.Addr().Is4() || subnet != subnet.Masked() || subnet.Bits() > 30 {
		return fmt.Errorf("subnet %q is not an IPv4 network of /30 or wider", c.Subnet)
	}
	host, err := netip.ParseAddr(c.HostAddress)
	if err != nil || !subnet.Contains(host) {
		return fmt.Errorf("host address %q is not in %s", c.HostAddress, subnet)
	}
	gw, err := netip.ParseAddr(c.Gateway)
	if err != nil || !subnet.Contains(gw) {
		return fmt.Errorf("gateway %q is not in %s", c.Gateway, subnet)
	}
	if len(c.DNS) == 0 {
		return errors.New("no name server")
	}
	for _, d := range c.DNS {
		if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
			return fmt.Errorf("name server %q is not an IPv4 address", d)
		}
	}
	r, err := netip.ParsePrefix(c.Range)
	if err != nil || r != r.Masked() || !r.Addr().Is4() {
		return fmt.Errorf("range %q is not an IPv4 block such as 192.168.1.224/27", c.Range)
	}
	if r.Bits() < subnet.Bits() || !subnet.Contains(r.Addr()) {
		return fmt.Errorf("range %s is not inside the LAN %s", r, subnet)
	}
	if r.Bits() > 29 {
		return fmt.Errorf("range %s is too small: give containers at least a /29", r)
	}
	if r == subnet {
		return fmt.Errorf("range %s is the whole LAN; set aside a block outside its DHCP pool instead", r)
	}
	if r.Contains(host) {
		return fmt.Errorf("range %s holds the host's own address %s", r, host)
	}
	if r.Contains(gw) {
		return fmt.Errorf("range %s holds the gateway %s", r, gw)
	}
	var slices []netip.Prefix
	for project, s := range c.Tenants {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() || p.Bits() < r.Bits() || !r.Contains(p.Addr()) {
			return fmt.Errorf("slice %q of project %s is not inside the range %s", s, project, r)
		}
		for _, q := range slices {
			if q.Overlaps(p) {
				return fmt.Errorf("slice %s of project %s overlaps another tenant's %s", p, project, q)
			}
		}
		slices = append(slices, p)
	}
	return nil
}

// Parse decodes and validates lan.json.
func Parse(b []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Tenants == nil {
		c.Tenants = map[string]string{}
	}
	return c, c.Validate()
}

// Format encodes a record for lan.json.
func Format(c Config) []byte {
	if c.Tenants == nil {
		c.Tenants = map[string]string{}
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return append(b, '\n')
}

// Allocate finds the first free aligned slice of size addresses in Range.
// The slice that holds the host's shim address comes last: a container can
// never take that address, so the slice would hold one address fewer than
// asked for. It is handed out only when no other slice is free.
func (c Config) Allocate(size int) (netip.Prefix, error) {
	bits := 0
	for n := 1; n < size; n <<= 1 {
		bits++
	}
	if size < 4 || 1<<bits != size {
		return netip.Prefix{}, fmt.Errorf("a slice holds a power of two addresses, at least 4; %d is not one", size)
	}
	r, err := netip.ParsePrefix(c.Range)
	if err != nil {
		return netip.Prefix{}, err
	}
	want := 32 - bits
	if want < r.Bits() {
		return netip.Prefix{}, fmt.Errorf("the range %s holds fewer than %d addresses", r, size)
	}
	var taken []netip.Prefix
	for _, s := range c.Tenants {
		if p, err := netip.ParsePrefix(s); err == nil {
			taken = append(taken, p)
		}
	}
	shim := c.ShimAddress()
	var withShim netip.Prefix
	for a := r.Addr(); r.Contains(a); {
		cand := netip.PrefixFrom(a, want)
		free := true
		for _, t := range taken {
			free = free && !t.Overlaps(cand)
		}
		switch {
		case free && !cand.Contains(shim):
			return cand, nil
		case free && !withShim.IsValid():
			withShim = cand
		}
		next, ok := addN(a, uint32(size))
		if !ok {
			break
		}
		a = next
	}
	if withShim.IsValid() {
		return withShim, nil
	}
	return netip.Prefix{}, fmt.Errorf("the range %s has no free slice of %d addresses left", r, size)
}

// Usable is how many addresses of a slice a container can take: all of them
// but the host's shim address, if the slice holds it.
func (c Config) Usable(slice netip.Prefix) int {
	n := 1 << (32 - slice.Bits())
	if slice.Contains(c.ShimAddress()) {
		n--
	}
	return n
}

func addN(a netip.Addr, n uint32) (netip.Addr, bool) {
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if v+n < v {
		return netip.Addr{}, false
	}
	v += n
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// ProjectKeys is what a tenant project's config carries for its slice.
func (c Config) ProjectKeys(slice string) map[string]string {
	return map[string]string{
		KeyRange: slice, KeySubnet: c.Subnet, KeyGateway: c.Gateway,
		KeyDNS: strings.Join(c.DNS, ","), KeyReserved: strings.Join(c.Reserved(), ","),
	}
}

// AllKeys lists the project keys ProjectKeys writes, so a revoke clears them.
var AllKeys = []string{KeyRange, KeySubnet, KeyGateway, KeyDNS, KeyReserved}

// Grant is one tenant's view of the LAN, read from its project config.
type Grant struct {
	Range    netip.Prefix
	Subnet   netip.Prefix
	Gateway  netip.Addr
	DNS      []netip.Addr
	Reserved []netip.Addr
}

// FromProject reads a tenant's slice. ok is false when the tenant has none
// or the keys do not make sense together.
func FromProject(cfg map[string]string) (Grant, bool) {
	var g Grant
	var err error
	if cfg[KeyRange] == "" {
		return g, false
	}
	if g.Range, err = netip.ParsePrefix(cfg[KeyRange]); err != nil {
		return g, false
	}
	if g.Subnet, err = netip.ParsePrefix(cfg[KeySubnet]); err != nil || !g.Subnet.Contains(g.Range.Addr()) {
		return g, false
	}
	if g.Gateway, err = netip.ParseAddr(cfg[KeyGateway]); err != nil {
		return g, false
	}
	for _, s := range strings.Split(cfg[KeyDNS], ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			g.DNS = append(g.DNS, a)
		}
	}
	for _, s := range strings.Split(cfg[KeyReserved], ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			g.Reserved = append(g.Reserved, a)
		}
	}
	return g, len(g.DNS) > 0
}

// Check says why addr cannot be a new container's address, or nil.
func (g Grant) Check(addr string, used map[string]bool) error {
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || !a.Is4() {
		return fmt.Errorf("%q is not an IPv4 address", addr)
	}
	if !g.Range.Contains(a) {
		return fmt.Errorf("%s is outside this project's LAN addresses, %s", a, g.Range)
	}
	if a == g.Subnet.Masked().Addr() || a == last(g.Subnet) {
		return fmt.Errorf("%s is the LAN's network or broadcast address", a)
	}
	for _, r := range g.Reserved {
		if a == r {
			return fmt.Errorf("%s is taken by the host or the gateway", a)
		}
	}
	if used[a.String()] {
		return fmt.Errorf("%s is already used by another instance", a)
	}
	return nil
}

// Next is the first address in the slice a new container can take, or the
// zero Addr when the slice is full.
func (g Grant) Next(used map[string]bool) netip.Addr {
	for a := g.Range.Masked().Addr(); g.Range.Contains(a); a = a.Next() {
		if g.Check(a.String(), used) == nil {
			return a
		}
	}
	return netip.Addr{}
}

func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// NetworkConfig is the cloud-init network configuration (version 2) that
// gives eth0 a fixed address. Every value in it has been parsed as an
// address, so nothing a tenant types reaches the YAML unchecked.
//
// The default route is written as 0.0.0.0/0, not "default": the cloud-init
// in Debian 13, openSUSE Leap 16 and Rocky and AlmaLinux 9 and 10 rejects
// "default" as an address and leaves the container without a network, or
// on a DHCP address the console does not know about.
func (g Grant) NetworkConfig(addr netip.Addr) string {
	dns := make([]string, 0, len(g.DNS))
	for _, d := range g.DNS {
		dns = append(dns, d.String())
	}
	sort.Strings(dns)
	return fmt.Sprintf(`version: 2
ethernets:
  eth0:
    dhcp4: false
    addresses: [%s/%d]
    routes:
      - to: 0.0.0.0/0
        via: %s
    nameservers:
      addresses: [%s]
`, addr, g.Subnet.Bits(), g.Gateway, strings.Join(dns, ", "))
}

// UserData is cloud-init user data that writes the grant's name servers to
// /etc/resolv.conf, for images whose cloud-init ignores the name servers in
// NetworkConfig. It is empty for every other image. Alpine's is the one that
// needs it: its network renderer drops them, which leaves a container with a
// fixed address and no DNS.
func (g Grant) UserData(image string) string {
	if !NeedsUserData(image) {
		return ""
	}
	dns := make([]string, 0, len(g.DNS))
	for _, d := range g.DNS {
		dns = append(dns, d.String())
	}
	sort.Strings(dns)
	return fmt.Sprintf(`#cloud-config
manage_resolv_conf: true
resolv_conf:
  nameservers: [%s]
`, strings.Join(dns, ", "))
}

// NeedsUserData reports whether a fixed address on image also needs UserData.
func NeedsUserData(image string) bool { return strings.HasPrefix(image, "alpine/") }
