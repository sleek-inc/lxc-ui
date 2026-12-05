package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tailscale is the one VPN an lxc-ui machine may run, and tailscaled is the
// one daemon besides sshd that verify lets hold a TCP socket outside
// loopback. Only in one shape, though:
//
//   - the socket is tailscaled's peer API, on one of this node's own
//     Tailscale addresses, at the port the daemon itself reports, held by
//     tailscaled.service and bound to tailscale0 with SO_BINDTODEVICE, so the
//     kernel does not answer it from the physical network;
//   - the daemon is 1.106 or newer, the first release whose WireGuard
//     handshake adds ML-KEM-768 to X25519;
//   - Tailscale SSH, the web client, Serve and Funnel are all off. Each of
//     them would let the tailnet, or with Funnel the internet, reach this
//     host past sshd and Cloudflare Access, and in kernel mode most of them
//     never show up as a kernel listener at all.
//
// Its UDP port (41641 by default) is not a TCP listener and needs no
// exception. When no tailscaled runs, none of this applies.

// tailscaleMin is the oldest tailscaled verify accepts.
var tailscaleMin = [2]int{1, 106}

// tailnetRanges are the address blocks Tailscale assigns node addresses from.
var tailnetRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// tailscaleState is what tailscaled's local API says about itself.
type tailscaleState struct {
	Version      string
	IPs          []netip.Addr
	PeerAPI      []netip.AddrPort
	RunSSH       bool
	RunWebClient bool
	// Serve lists the parts of the serve config that are set: anything
	// there means Serve or Funnel is on.
	Serve []string
}

// tailscaleClient speaks HTTP to tailscaled's local API on its unix socket.
func (e *Env) tailscaleClient() *http.Client {
	sock := e.P(pathTailscaleSock)
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (e *Env) tailscaleGet(ctx context.Context, path string, into any) error {
	// tailscaled accepts this Host, and no other, from a client without a
	// password.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock"+path, nil)
	if err != nil {
		return err
	}
	resp, err := e.tailscaleClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("GET %s: %v", path, err)
	}
	return nil
}

// tailscale reads the daemon's version, addresses, peer API and the
// settings that would open this host to the tailnet.
func (e *Env) tailscale(ctx context.Context) (tailscaleState, error) {
	var st tailscaleState
	var status struct {
		Version string
		Self    *struct {
			TailscaleIPs []netip.Addr
			PeerAPIURL   []string
		}
	}
	if err := e.tailscaleGet(ctx, "/localapi/v0/status?peers=false", &status); err != nil {
		return st, err
	}
	st.Version = status.Version
	if status.Self != nil {
		st.IPs = status.Self.TailscaleIPs
		for _, s := range status.Self.PeerAPIURL {
			u, err := url.Parse(s)
			if err != nil {
				return st, fmt.Errorf("peer API URL %q: %v", s, err)
			}
			ap, err := netip.ParseAddrPort(u.Host)
			if err != nil {
				return st, fmt.Errorf("peer API URL %q: %v", s, err)
			}
			st.PeerAPI = append(st.PeerAPI, ap)
		}
	}
	var prefs struct{ RunSSH, RunWebClient bool }
	if err := e.tailscaleGet(ctx, "/localapi/v0/prefs", &prefs); err != nil {
		return st, err
	}
	st.RunSSH, st.RunWebClient = prefs.RunSSH, prefs.RunWebClient
	// The serve config is checked field by field without knowing the
	// fields: one a later release adds counts as set unless it is empty.
	var serve map[string]json.RawMessage
	if err := e.tailscaleGet(ctx, "/localapi/v0/serve-config", &serve); err != nil {
		return st, err
	}
	for k, v := range serve {
		if !emptyJSON(v) {
			st.Serve = append(st.Serve, k)
		}
	}
	sort.Strings(st.Serve)
	return st, nil
}

func emptyJSON(v json.RawMessage) bool {
	switch string(bytes.TrimSpace(v)) {
	case "", "null", "{}", "[]", "false", `""`, "0":
		return true
	}
	return false
}

// versionAtLeast reports whether a tailscaled version such as
// "1.106.2-t6c1f0f1d2-g0123456789ab" is at least major.minor.
func versionAtLeast(v string, major, minor int) bool {
	core, _, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	mnr, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > major || (maj == major && mnr >= minor)
}

// tailscaleProblems lists what is wrong with a running tailscaled.
func tailscaleProblems(st tailscaleState) []string {
	var out []string
	if !versionAtLeast(st.Version, tailscaleMin[0], tailscaleMin[1]) {
		out = append(out, fmt.Sprintf("version %q is older than %d.%d, the first with post-quantum (ML-KEM-768) key exchange", st.Version, tailscaleMin[0], tailscaleMin[1]))
	}
	if st.RunSSH {
		out = append(out, "Tailscale SSH is on (tailscale set --ssh=false)")
	}
	if st.RunWebClient {
		out = append(out, "the web client is on (tailscale set --webclient=false)")
	}
	if len(st.Serve) > 0 {
		out = append(out, fmt.Sprintf("Serve or Funnel is configured (%s; tailscale serve reset)", strings.Join(st.Serve, ", ")))
	}
	return out
}

// tailscaledRunning reports whether a tailscaled process exists, in its unit
// or anywhere else.
func (e *Env) tailscaledRunning() bool {
	if pids, _ := e.unitPIDs(TailscaleUnit); len(pids) > 0 {
		return true
	}
	entries, err := os.ReadDir(e.P("/proc"))
	if err != nil {
		return false
	}
	for _, en := range entries {
		if _, err := strconv.Atoi(en.Name()); err != nil {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(e.P("/proc"), en.Name(), "comm")); err == nil && strings.TrimSpace(string(b)) == "tailscaled" {
			return true
		}
	}
	return false
}

// ifindex is the index of a network interface, from sysfs.
func (e *Env) ifindex(name string) (int, error) {
	b, err := os.ReadFile(e.P("/sys/class/net/" + name + "/ifindex"))
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("bad ifindex %q for %s", strings.TrimSpace(string(b)), name)
	}
	return n, nil
}

func inTailnet(a netip.Addr) bool {
	for _, p := range tailnetRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// tsVerdict is verify's ruling on tailscaled.
type tsVerdict struct {
	// problems are wrong with Tailscale as a whole.
	problems []string
	// why says, for each of tailscaled's listeners outside loopback that
	// may not stay, why not. A listener that is absent may stay.
	why map[uint64]string
}

// tailscaleVerdict rules on tailscaled: its settings, and each of its
// listeners outside loopback. Anything it cannot establish is a refusal.
func (v *verifier) tailscaleVerdict(listeners []Listener, owners map[uint64][]Proc) tsVerdict {
	out := tsVerdict{why: map[uint64]string{}}
	var mine []Listener
	for _, l := range listeners {
		if !l.Loopback() && allNamed(owners[l.Inode], "tailscaled") {
			mine = append(mine, l)
		}
	}
	if len(mine) == 0 && !v.e.tailscaledRunning() {
		return out
	}
	deny := func(why string) tsVerdict {
		for _, l := range mine {
			out.why[l.Inode] = why
		}
		return out
	}
	st, err := v.e.tailscale(v.ctx)
	if err != nil {
		out.problems = append(out.problems, fmt.Sprintf("tailscaled runs but its local API at %s did not answer: %v", pathTailscaleSock, err))
		return deny("its settings could not be read")
	}
	if out.problems = tailscaleProblems(st); len(out.problems) > 0 {
		return deny("its settings are not allowed")
	}
	if len(mine) == 0 {
		return out
	}

	unit := map[int]bool{}
	pids, err := v.e.unitPIDs(TailscaleUnit)
	if err != nil {
		return deny(fmt.Sprintf("cannot read %s's cgroup: %v", TailscaleUnit, err))
	}
	for _, p := range pids {
		unit[p] = true
	}
	tun, tunErr := v.e.ifindex(TailscaleIface)
	var bound map[uint64]int
	boundErr := errors.New("this build cannot read socket bindings")
	if v.e.BoundDevs != nil {
		bound, boundErr = v.e.BoundDevs()
	}
	ips := map[netip.Addr]bool{}
	for _, a := range st.IPs {
		ips[a.Unmap()] = true
	}
	peerAPI := map[netip.AddrPort]bool{}
	for _, ap := range st.PeerAPI {
		peerAPI[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = true
	}
	for _, l := range mine {
		addr, _ := netip.AddrFromSlice(l.IP)
		addr = addr.Unmap()
		inUnit := true
		for _, p := range owners[l.Inode] {
			inUnit = inUnit && unit[p.PID]
		}
		var why string
		switch {
		case !inTailnet(addr) || !ips[addr]:
			why = "not on one of this node's Tailscale addresses"
		case !peerAPI[netip.AddrPortFrom(addr, uint16(l.Port))]:
			why = "not its peer API"
		case !inUnit:
			why = "not held by " + TailscaleUnit
		case tunErr != nil:
			why = fmt.Sprintf("cannot find %s: %v", TailscaleIface, tunErr)
		case boundErr != nil:
			why = fmt.Sprintf("cannot tell which interface it is bound to: %v", boundErr)
		case bound[l.Inode] != tun:
			why = "not bound to " + TailscaleIface
		default:
			continue
		}
		out.why[l.Inode] = why
	}
	return out
}
