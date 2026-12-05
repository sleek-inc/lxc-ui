package ctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const (
	tsPID     = 1100
	tsIfindex = 7
	tsIPv4    = "100.101.102.103"
	tsIPv6    = "fd7a:115c:a1e0::6801:6667"
	tsPort    = 45678
	tsInode4  = 400
	tsInode6  = 401
)

// fakeTailscaled stands in for tailscaled's local API.
type fakeTailscaled struct {
	mu      sync.Mutex
	version string
	peerAPI []string
	prefs   map[string]any
	serve   string // the serve-config body
	broken  bool
	srv     *http.Server
}

func (f *fakeTailscaled) set(fn func(*fakeTailscaled)) { f.mu.Lock(); fn(f); f.mu.Unlock() }

func (f *fakeTailscaled) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// The real daemon refuses any other Host from a client without a password.
	if r.Host != "local-tailscaled.sock" || r.Method != http.MethodGet {
		http.Error(w, "invalid localapi request", http.StatusForbidden)
		return
	}
	if f.broken {
		http.Error(w, "backend not ready", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/localapi/v0/status":
		json.NewEncoder(w).Encode(map[string]any{
			"Version":      f.version,
			"BackendState": "Running",
			"Self":         map[string]any{"TailscaleIPs": []string{tsIPv4, tsIPv6}, "PeerAPIURL": f.peerAPI},
		})
	case "/localapi/v0/prefs":
		json.NewEncoder(w).Encode(f.prefs)
	case "/localapi/v0/serve-config":
		w.Write([]byte(f.serve))
	default:
		http.NotFound(w, r)
	}
}

// withTailscale gives the machine a healthy tailscaled in kernel mode: its
// peer API on both of the node's addresses, bound to tailscale0, held by
// tailscaled.service, and its local API on the usual socket.
func (m *machine) withTailscale() *fakeTailscaled {
	m.t.Helper()
	f := &fakeTailscaled{
		version: "1.106.2-t6c1f0f1d2-g0123456789ab",
		peerAPI: []string{fmt.Sprintf("http://%s:%d", tsIPv4, tsPort), fmt.Sprintf("http://[%s]:%d", tsIPv6, tsPort)},
		prefs:   map[string]any{"ControlURL": "https://controlplane.tailscale.com", "RunSSH": false, "RunWebClient": false, "ShieldsUp": false},
		serve:   "null",
	}
	m.listeners = append(m.listeners, fakeListener{tsIPv4, tsPort, tsInode4}, fakeListener{tsIPv6, tsPort, tsInode6})
	m.procs[tsPID] = &fakeProc{comm: "tailscaled", inodes: []int{tsInode4, tsInode6}}
	m.syncProc()
	m.write(pathCgroup+"/"+TailscaleUnit+"/cgroup.procs", fmt.Sprintf("%d\n", tsPID), 0o644)
	m.write("/sys/class/net/"+TailscaleIface+"/ifindex", fmt.Sprintf("%d\n", tsIfindex), 0o444)
	m.e.BoundDevs = func() (map[uint64]int, error) {
		return map[uint64]int{100: 0, 104: 0, 102: 0, tsInode4: tsIfindex, tsInode6: tsIfindex}, nil
	}
	sock := m.path(pathTailscaleSock)
	os.MkdirAll(m.path("/var/run/tailscale"), 0o755)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		m.t.Fatal(err)
	}
	f.srv = &http.Server{Handler: f}
	go f.srv.Serve(ln)
	m.t.Cleanup(func() { f.srv.Close() })
	return f
}

func TestTailscaleInKernelModePassesAllNineteen(t *testing.T) {
	m := newMachine(t)
	m.withTailscale()
	rep := m.e.Verify(ctx)
	if passed, bad := rep.Counts(); passed != 19 || bad != 0 {
		t.Fatalf("%d passed, %d failed: %v", passed, bad, failed(rep))
	}
	// Newer releases pass too.
	for _, v := range []string{"1.106.0", "1.107.0-dev20261201", "1.110.4-tabc", "2.0.0"} {
		m := newMachine(t)
		m.withTailscale().set(func(f *fakeTailscaled) { f.version = v })
		if got := failed(m.e.Verify(ctx)); len(got) != 0 {
			t.Errorf("version %s: %v", v, got)
		}
	}
}

func TestTailscaleIsRefusedInEveryOtherShape(t *testing.T) {
	type sabotage struct {
		name   string
		do     func(m *machine, f *fakeTailscaled)
		detail string
	}
	rogue := func(ip string, port, inode int) func(*machine, *fakeTailscaled) {
		return func(m *machine, f *fakeTailscaled) {
			m.listeners = append(m.listeners, fakeListener{ip, port, inode})
			m.procs[tsPID].inodes = append(m.procs[tsPID].inodes, inode)
			m.syncProc()
			devs, _ := m.e.BoundDevs()
			devs[uint64(inode)] = tsIfindex
			m.e.BoundDevs = func() (map[uint64]int, error) { return devs, nil }
		}
	}
	cases := []sabotage{
		// The daemon's settings.
		{"a release without post-quantum key exchange", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.version = "1.104.1-t1234" }) },
			`Tailscale: version "1.104.1-t1234" is older than 1.106`},
		{"an unparseable version", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.version = "devel" }) }, `version "devel" is older`},
		{"Tailscale SSH on", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.prefs["RunSSH"] = true }) }, "Tailscale SSH is on"},
		{"the web client on", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.prefs["RunWebClient"] = true }) }, "web client is on"},
		{"Serve proxying the Incus API", func(m *machine, f *fakeTailscaled) {
			f.set(func(f *fakeTailscaled) {
				f.serve = `{"TCP":{"443":{"HTTPS":true}},"Web":{"node.tail1234.ts.net:443":{"Handlers":{"/":{"Proxy":"https+insecure://127.0.0.1:8443"}}}}}`
			})
		}, "Serve or Funnel is configured (TCP, Web"},
		{"Funnel", func(m *machine, f *fakeTailscaled) {
			f.set(func(f *fakeTailscaled) { f.serve = `{"AllowFunnel":{"node.tail1234.ts.net:443":true}}` })
		}, "Serve or Funnel is configured (AllowFunnel"},
		{"a serve field this build does not know", func(m *machine, f *fakeTailscaled) {
			f.set(func(f *fakeTailscaled) { f.serve = `{"TCP":{},"SomethingNew":{"x":1}}` })
		}, "configured (SomethingNew"},
		{"local API failing", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.broken = true }) }, "local API at /var/run/tailscale/tailscaled.sock did not answer"},
		{"local API gone while the daemon runs", func(m *machine, f *fakeTailscaled) {
			f.srv.Close()
			os.Remove(m.path(pathTailscaleSock))
		}, "did not answer"},
		{"a daemon with no listener and SSH on", func(m *machine, f *fakeTailscaled) {
			m.listeners = m.listeners[:len(m.listeners)-2]
			m.procs[tsPID].inodes = nil
			m.syncProc()
			f.set(func(f *fakeTailscaled) { f.prefs["RunSSH"] = true })
		}, "Tailscale SSH is on"},

		// Its listeners.
		{"peer API answering the physical network", func(m *machine, f *fakeTailscaled) {
			m.e.BoundDevs = func() (map[uint64]int, error) { return map[uint64]int{tsInode4: 0, tsInode6: tsIfindex}, nil }
		}, tsIPv4 + ":45678 (tailscaled, not bound to tailscale0)"},
		{"peer API bound to another interface", func(m *machine, f *fakeTailscaled) {
			m.e.BoundDevs = func() (map[uint64]int, error) { return map[uint64]int{tsInode4: 2, tsInode6: tsIfindex}, nil }
		}, "not bound to tailscale0"},
		{"socket bindings unreadable", func(m *machine, f *fakeTailscaled) {
			m.e.BoundDevs = func() (map[uint64]int, error) { return nil, errors.New("operation not permitted") }
		}, "cannot tell which interface it is bound to: operation not permitted"},
		{"no tailscale0", func(m *machine, f *fakeTailscaled) { os.RemoveAll(m.path("/sys/class/net/" + TailscaleIface)) }, "cannot find tailscale0"},
		{"a SOCKS5 proxy on every address", rogue("0.0.0.0", 1055, 402), "0.0.0.0:1055 (tailscaled, not on one of this node's Tailscale addresses)"},
		{"a listener on the LAN address", rogue("192.168.1.5", 41112, 403), "not on one of this node's Tailscale addresses"},
		{"a Tailscale address that is not this node's", rogue("100.64.0.9", tsPort, 404), "not on one of this node's Tailscale addresses"},
		{"another port on the node's address", rogue(tsIPv4, 443, 405), tsIPv4 + ":443 (tailscaled, not its peer API)"},
		{"the daemon reports no peer API", func(m *machine, f *fakeTailscaled) { f.set(func(f *fakeTailscaled) { f.peerAPI = nil }) }, "not its peer API"},
		{"a tailscaled outside its unit", func(m *machine, f *fakeTailscaled) {
			m.write(pathCgroup+"/"+TailscaleUnit+"/cgroup.procs", "", 0o644)
		}, "not held by tailscaled.service"},
		{"a second process sharing the peer API socket", func(m *machine, f *fakeTailscaled) {
			m.procs[1200] = &fakeProc{comm: "nc", inodes: []int{tsInode4}}
			m.syncProc()
		}, tsIPv4 + ":45678 (nc,tailscaled)"},
		{"something else on the Tailscale address", func(m *machine, f *fakeTailscaled) {
			m.listeners = append(m.listeners, fakeListener{tsIPv4, 8080, 406})
			m.procs[1300] = &fakeProc{comm: "python3", inodes: []int{406}}
			m.syncProc()
		}, tsIPv4 + ":8080 (python3)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMachine(t)
			f := m.withTailscale()
			c.do(m, f)
			got := failed(m.e.Verify(ctx))
			if len(got) != 1 {
				t.Fatalf("want only %q to fail, got %v", cListeners, got)
			}
			if d, ok := got[cListeners]; !ok || !strings.Contains(d, c.detail) {
				t.Errorf("detail = %q, want it to contain %q", d, c.detail)
			}
		})
	}
}

func TestNoTailscaleNeedsNoTailscale(t *testing.T) {
	// A machine without tailscaled has no local API to ask, and that is fine.
	m := newMachine(t)
	m.e.BoundDevs = func() (map[uint64]int, error) { t.Error("socket bindings read without tailscaled"); return nil, nil }
	if got := failed(m.e.Verify(ctx)); len(got) != 0 {
		t.Fatal(got)
	}
	// A process calling itself tailscaled, outside any unit, makes the
	// settings matter again.
	m.procs[tsPID] = &fakeProc{comm: "tailscaled"}
	m.syncProc()
	if d := failed(m.e.Verify(ctx))[cListeners]; !strings.Contains(d, "did not answer") {
		t.Errorf("detail = %q", d)
	}
}

func TestTailscaleVersions(t *testing.T) {
	for v, want := range map[string]bool{
		"1.106.0": true, "1.106.2-t6c1f0f1d2-g0123456789ab": true, "1.107.0-dev": true, "1.200.1": true, "2.0.0": true,
		"1.104.1": false, "1.98.0": false, "0.200.0": false, "": false, "1": false, "devel": false, "1.x.0": false,
	} {
		if got := versionAtLeast(v, 1, 106); got != want {
			t.Errorf("versionAtLeast(%q) = %v", v, got)
		}
	}
}

func TestEmptyServeConfigValues(t *testing.T) {
	for _, s := range []string{"null", "{}", "[]", "false", `""`, "0", " {} "} {
		if !emptyJSON(json.RawMessage(s)) {
			t.Errorf("%q not seen as empty", s)
		}
	}
	for _, s := range []string{`{"a":1}`, "[1]", "true", `"x"`, "1"} {
		if emptyJSON(json.RawMessage(s)) {
			t.Errorf("%q seen as empty", s)
		}
	}
}

// ---- sock_diag against the real kernel ----

func TestRealSockDiagSeesBindToDevice(t *testing.T) {
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback TCP here")
	}
	defer plain.Close()
	// A listener bound to lo, the way tailscaled binds its peer API to
	// tailscale0. Binding to a device needs CAP_NET_RAW.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, "lo")
		}); err != nil {
			return err
		}
		return serr
	}}
	boundLn, boundErr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if boundErr == nil {
		defer boundLn.Close()
	}

	devs, err := sockDiagBoundDevs()
	if err != nil {
		t.Skipf("sock_diag is not available here: %v", err)
	}
	e := &Env{Root: "/"}
	listeners, err := e.tcpListeners()
	if err != nil {
		t.Fatal(err)
	}
	inode := func(ln net.Listener) uint64 {
		port := ln.Addr().(*net.TCPAddr).Port
		for _, l := range listeners {
			if l.Port == port && l.IP.Equal(net.IPv4(127, 0, 0, 1)) {
				return l.Inode
			}
		}
		t.Fatalf("procfs does not show 127.0.0.1:%d", port)
		return 0
	}
	if dev, ok := devs[inode(plain)]; !ok || dev != 0 {
		t.Errorf("unbound listener: dev %d, seen %v", dev, ok)
	}
	if boundErr != nil {
		t.Logf("cannot bind to a device here (%v); only the unbound case was checked", boundErr)
		return
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if dev := devs[inode(boundLn)]; dev != lo.Index {
		t.Errorf("listener bound to lo: dev %d, want %d", dev, lo.Index)
	}
}
