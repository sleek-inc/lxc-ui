package ctl

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ---- accounts ----

// Account is one line of /etc/passwd.
type Account struct {
	Name     string
	UID, GID int
	Home     string
	Shell    string
}

// Group is one line of /etc/group.
type Group struct {
	Name    string
	GID     int
	Members []string
}

func (e *Env) lines(abs string) ([]string, error) {
	b, err := os.ReadFile(e.P(abs))
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n"), nil
}

func (e *Env) account(name string) (Account, error) {
	lines, err := e.lines("/etc/passwd")
	if err != nil {
		return Account{}, err
	}
	for _, l := range lines {
		f := strings.Split(l, ":")
		if len(f) < 7 || f[0] != name {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			return Account{}, fmt.Errorf("/etc/passwd: bad entry for %s", name)
		}
		return Account{Name: name, UID: uid, GID: gid, Home: f[5], Shell: f[6]}, nil
	}
	return Account{}, fmt.Errorf("no account named %s", name)
}

func (e *Env) groups() ([]Group, error) {
	lines, err := e.lines("/etc/group")
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, l := range lines {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		g := Group{Name: f[0], GID: gid}
		for _, m := range strings.Split(f[3], ",") {
			if m != "" {
				g.Members = append(g.Members, m)
			}
		}
		out = append(out, g)
	}
	return out, nil
}

func (e *Env) group(name string) (Group, error) {
	gs, err := e.groups()
	if err != nil {
		return Group{}, err
	}
	for _, g := range gs {
		if g.Name == name {
			return g, nil
		}
	}
	return Group{}, fmt.Errorf("no group named %s", name)
}

// sudoMentions returns every sudoers line that could grant something to
// user: lines naming the user or its group, and lines that apply to ALL.
func (e *Env) sudoMentions(user string) ([]string, error) {
	files := []string{"/etc/sudoers"}
	if entries, err := os.ReadDir(e.P("/etc/sudoers.d")); err == nil {
		for _, en := range entries {
			// sudo skips names with a dot or ending in ~, and so do we.
			if !en.IsDir() && !strings.Contains(en.Name(), ".") && !strings.HasSuffix(en.Name(), "~") {
				files = append(files, "/etc/sudoers.d/"+en.Name())
			}
		}
	}
	var hits []string
	for _, f := range files {
		lines, err := e.lines(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "Defaults") || strings.HasPrefix(l, "@include") {
				continue
			}
			fields := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '=' })
			if len(fields) == 0 {
				continue
			}
			hit := fields[0] == "ALL"
			for _, tok := range fields {
				hit = hit || tok == user || tok == "%"+user
			}
			if hit {
				hits = append(hits, f+": "+l)
			}
		}
	}
	return hits, nil
}

// ---- processes ----

// Proc is the part of /proc/PID/status that describes a process's privilege.
type Proc struct {
	PID        int
	Comm       string
	UID, GID   int
	Groups     []int
	NoNewPrivs bool
	CapEff     uint64
	CapBnd     uint64
	CapPrm     uint64
}

func (e *Env) proc(pid int) (Proc, error) {
	p := Proc{PID: pid, UID: -1, GID: -1, CapEff: ^uint64(0), CapBnd: ^uint64(0), CapPrm: ^uint64(0)}
	f, err := os.Open(e.P("/proc/" + strconv.Itoa(pid) + "/status"))
	if err != nil {
		return p, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(val)
		hex64 := func() uint64 {
			if len(fields) == 0 {
				return ^uint64(0)
			}
			n, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil {
				return ^uint64(0)
			}
			return n
		}
		switch key {
		case "Name":
			p.Comm = strings.TrimSpace(val)
		case "Uid":
			if len(fields) >= 2 {
				p.UID, _ = strconv.Atoi(fields[1]) // the effective uid
			}
		case "Gid":
			if len(fields) >= 2 {
				p.GID, _ = strconv.Atoi(fields[1])
			}
		case "Groups":
			for _, g := range fields {
				if n, err := strconv.Atoi(g); err == nil {
					p.Groups = append(p.Groups, n)
				}
			}
		case "NoNewPrivs":
			p.NoNewPrivs = len(fields) == 1 && fields[0] == "1"
		case "CapEff":
			p.CapEff = hex64()
		case "CapBnd":
			p.CapBnd = hex64()
		case "CapPrm":
			p.CapPrm = hex64()
		}
	}
	return p, sc.Err()
}

// unitPIDs lists the processes in a systemd unit's cgroup. An inactive unit
// has no cgroup and no processes.
func (e *Env) unitPIDs(unit string) ([]int, error) {
	b, err := os.ReadFile(e.P(pathCgroup + "/" + unit + "/cgroup.procs"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			pids = append(pids, n)
		}
	}
	return pids, nil
}

// socketOwners maps every socket inode to the processes holding it open.
func (e *Env) socketOwners() (map[uint64][]Proc, error) {
	entries, err := os.ReadDir(e.P("/proc"))
	if err != nil {
		return nil, err
	}
	owners := map[uint64][]Proc{}
	for _, en := range entries {
		pid, err := strconv.Atoi(en.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join(e.P("/proc"), en.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // the process went away, or is not ours to read
		}
		comm := ""
		if b, err := os.ReadFile(filepath.Join(e.P("/proc"), en.Name(), "comm")); err == nil {
			comm = strings.TrimSpace(string(b))
		}
		seen := map[uint64]bool{}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 64)
			if err != nil || seen[ino] {
				continue
			}
			seen[ino] = true
			owners[ino] = append(owners[ino], Proc{PID: pid, Comm: comm})
		}
	}
	return owners, nil
}

// ---- TCP listeners ----

// Listener is one listening TCP socket in the host network namespace.
type Listener struct {
	IP    net.IP
	Port  int
	Inode uint64
}

func (l Listener) String() string { return net.JoinHostPort(l.IP.String(), strconv.Itoa(l.Port)) }

// Loopback reports whether only this machine can reach the listener.
func (l Listener) Loopback() bool { return l.IP.IsLoopback() }

// parseProcNetAddr decodes the address column of /proc/net/tcp and tcp6. The
// kernel prints each 32-bit word of the address in host byte order.
func parseProcNetAddr(s string) (net.IP, int, error) {
	addr, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(addr) != 8 && len(addr) != 32) {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	raw, err := hex.DecodeString(addr)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return nil, 0, err
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		if nativeLittleEndian {
			ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
		} else {
			copy(ip[w:w+4], raw[w:w+4])
		}
	}
	return ip, int(port), nil
}

// tcpListeners reads every listening TCP socket from procfs. Sockets inside
// containers live in other network namespaces and do not appear here.
func (e *Env) tcpListeners() ([]Listener, error) {
	var out []Listener
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		lines, err := e.lines(file)
		if errors.Is(err, os.ErrNotExist) && file == "/proc/net/tcp6" {
			continue // IPv6 is disabled
		}
		if err != nil {
			return nil, err
		}
		for _, l := range lines[1:] {
			f := strings.Fields(l)
			if len(f) < 10 || f[3] != "0A" { // 0A is TCP_LISTEN
				continue
			}
			ip, port, err := parseProcNetAddr(f[1])
			if err != nil {
				return nil, fmt.Errorf("%s: %v", file, err)
			}
			ino, err := strconv.ParseUint(f[9], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s: bad inode %q", file, f[9])
			}
			out = append(out, Listener{IP: ip, Port: port, Inode: ino})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}
