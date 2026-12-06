// Package ctl is lxc-uictl: the one program that changes an lxc-ui machine.
//
// It imports no os/exec. What other tools learn by running commands, it reads
// directly: listeners and process credentials from procfs, service membership
// from cgroupfs, the firewall from netlink, accounts from /etc, and the engine
// through the Incus API on its unix socket. Every probe goes through Env, so
// the tests can point it at a fabricated machine.
package ctl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/sleek-inc/lxc-ui/internal/config"
	"github.com/sleek-inc/lxc-ui/internal/incus"
	"github.com/sleek-inc/lxc-ui/internal/lan"
	"github.com/sleek-inc/lxc-ui/internal/pqtls"
	"github.com/sleek-inc/lxc-ui/internal/release"
)

// Fixed names on an installed machine.
const (
	AppUser    = "lxcui"
	TunnelUser = "cloudflared"
	AppUnit    = "lxc-ui.service"
	SocketUnit = "lxc-ui.socket"
	TunnelUnit = "cloudflared-lxc-ui.service"
	Repo       = "sleek-inc/lxc-ui"
	Module     = "github.com/sleek-inc/lxc-ui"
	// ReleaseSite is the GitHub Pages site that serves signed releases.
	// docs/release-interface.md describes its layout.
	ReleaseSite   = "https://sleek-inc.github.io/lxc-ui"
	IncusAPIAddr  = "127.0.0.1:8443"
	TunnelMetrics = "127.0.0.1:20241"
	// TailscaleUnit and TailscaleIface are tailscaled's systemd unit and
	// the tunnel interface it runs in kernel mode.
	TailscaleUnit  = "tailscaled.service"
	TailscaleIface = "tailscale0"

	pathConfig = "/etc/lxc-ui/config.json"
	pathHost   = "/etc/lxc-ui/host.json"
	pathMap    = "/etc/lxc-ui/tenants.map"
	// pathAccessSeed holds the email edge apply put in the Access policy it
	// created, so tenant add does not ask the operator to add it again.
	pathAccessSeed = "/etc/lxc-ui/access-policy-seed"
	pathPin        = "/etc/lxc-ui/incus-server.crt"
	pathTenants    = "/var/lib/lxc-ui/tenants"
	pathAdminLog   = "/var/log/lxc-uictl/admin.log"
	pathVerifyLog  = "/var/log/lxc-uictl/verify.json"
	pathApp        = "/usr/local/bin/lxc-ui"
	pathCtl        = "/usr/local/sbin/lxc-uictl"
	pathShare      = "/usr/local/share/lxc-ui"
	pathManifest   = "/usr/local/share/lxc-ui/SHA256SUMS"
	pathRelease    = "/usr/local/share/lxc-ui/release"
	pathKitSource  = "/usr/local/share/lxc-ui/kit"
	pathUnits      = "/etc/systemd/system"
	pathSocket     = "/run/lxc-ui/http.sock"
	pathIncusSock  = "/var/lib/incus/unix.socket"
	pathTunnelDir  = "/etc/cloudflared"
	pathCgroup     = "/sys/fs/cgroup/system.slice"
	// pathTailscaleSock is tailscaled's local API, root only.
	pathTailscaleSock = "/var/run/tailscale/tailscaled.sock"
)

// Chain is one nftables base chain, as far as verify cares.
type Chain struct {
	Family string // inet, ip, ip6, ...
	Table  string
	Name   string
	Type   string // filter, nat, route
	Hook   string // input, forward, output, ... or "" for a regular chain
	Policy string // accept or drop
}

// Env is the machine as lxc-uictl sees it.
type Env struct {
	// Root is prepended to every absolute path. It is "/" on a real machine.
	Root string
	// Version is this binary's release tag.
	Version string

	Stdout, Stderr io.Writer
	Now            func() time.Time
	// Sleep waits. Nil does not wait, which is what tests want.
	Sleep  func(time.Duration)
	Getenv func(string) string
	// Euid is the effective uid. Changing commands need 0.
	Euid int

	// HTTP is the client for the outside world: the release site,
	// Cloudflare and the public hostname. On a real machine it does TLS 1.3
	// with hybrid ML-KEM key exchange and nothing else (internal/pqtls).
	HTTP *http.Client
	// Chains reads the live nftables base chains.
	Chains func() ([]Chain, error)
	// Signal sends a signal to a process.
	Signal func(pid int, sig syscall.Signal) error
	// IncusURL is where tenant certificates connect. Tests point it at the
	// fake daemon; a real machine uses https://127.0.0.1:8443.
	IncusURL string
	// ReleaseBase is where release directories are (ReleaseBase/vX.Y.Z/…),
	// and LatestURL the file naming the newest release.
	ReleaseBase, LatestURL string
	// ReleaseKeys are the keys a release manifest must be signed with when
	// no root is built in.
	ReleaseKeys []release.Key
	// Roots and Keyring: the root keys and the keyring built in. With a
	// root, release keys come from the newest keyring (keyring.go).
	Roots   []release.RootKey
	Keyring *release.Keyring
	// CloudflareAPI is the Cloudflare v4 API base.
	CloudflareAPI string
	// Arch is the machine architecture in Go's naming.
	Arch string
	// Links changes the host's network interfaces: the LAN shim.
	Links Links
	// Addrs lists an interface's addresses.
	Addrs func(iface string) ([]netip.Prefix, error)
	// BoundDevs maps the inode of every listening TCP socket to the index
	// of the interface it is bound to with SO_BINDTODEVICE, 0 for none.
	BoundDevs func() (map[uint64]int, error)
}

// NewEnv is the Env of the real machine.
func NewEnv(version string) *Env {
	roots, err := release.EmbeddedRoots()
	if err != nil {
		panic("lxc-uictl: built-in root: " + err.Error())
	}
	ring, err := release.EmbeddedKeyring()
	if err != nil {
		panic("lxc-uictl: built-in keyring: " + err.Error())
	}
	return &Env{
		Root: "/", Version: version, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, Sleep: time.Sleep, Getenv: os.Getenv, Euid: os.Geteuid(),
		HTTP: pqtls.Client(60 * time.Second), Chains: netlinkChains, Signal: syscall.Kill,
		IncusURL:      config.DefaultIncus,
		ReleaseBase:   ReleaseSite + "/releases",
		LatestURL:     ReleaseSite + "/latest",
		ReleaseKeys:   release.Trusted(),
		Roots:         roots,
		Keyring:       ring,
		CloudflareAPI: "https://api.cloudflare.com/client/v4",
		Arch:          runtime.GOARCH,
		Links:         newRtnl(lan.Shim),
		Addrs:         hostAddrs,
		BoundDevs:     sockDiagBoundDevs,
	}
}

func (e *Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
	}
}

// P maps an absolute path of the machine into Root.
func (e *Env) P(abs string) string {
	if e.Root == "" || e.Root == "/" {
		return abs
	}
	return filepath.Join(e.Root, abs)
}

func (e *Env) printf(format string, a ...any) { fmt.Fprintf(e.Stdout, format, a...) }

// step prints one result line in the fixed two-column form the kit's
// commands show to the operator.
func (e *Env) step(verb, what string) { e.printf("%-13s %s\n", verb, what) }

// Admin is the engine client on the root-only unix socket.
func (e *Env) Admin() *incus.API { return incus.NewUnix(e.P(pathIncusSock)) }

// Config loads the installed config file.
func (e *Env) Config() (config.File, error) { return config.Load(e.P(pathConfig)) }

// Host is what the installer recorded about this machine.
type Host struct {
	// SSHPorts are the ports sshd listened on at install time. They are the
	// only TCP ports allowed to face the network.
	SSHPorts []int `json:"ssh_ports"`
	// KitDir is the ~/.claude directory the kit was installed into.
	KitDir string `json:"kit_dir"`
	// Admin is the login name of the person who ran the installer.
	Admin string `json:"admin"`
}

func (e *Env) Host() (Host, error) {
	var h Host
	b, err := os.ReadFile(e.P(pathHost))
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("%s: %v", pathHost, err)
	}
	return h, nil
}

// appClient speaks HTTP to the web app on its unix socket, the way
// cloudflared does.
func (e *Env) appClient() *http.Client {
	sock := e.P(pathSocket)
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// writeFile replaces a file atomically, with the given mode and owner.
// Negative uid or gid leaves ownership alone.
func writeFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
