package ctl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// The host's LAN shim is made over rtnetlink, the same messages `ip link`,
// `ip addr` and `ip route` send. Constants are from linux/rtnetlink.h,
// linux/if_link.h and linux/if_addr.h.
const (
	iflaIfname        = 3
	iflaLink          = 5
	iflaLinkinfo      = 18
	iflaInfoKind      = 1
	iflaInfoData      = 2
	iflaMacvlanMode   = 1
	macvlanModeBridge = 4

	ifaLocal   = 2
	ifaAddress = 1

	rtaDst     = 1
	rtaOif     = 4
	rtaPrefsrc = 7

	rtTableMain  = 254
	rtProtStatic = 4
	rtScopeLink  = 253
	rtnUnicast   = 1

	nlaFNested = 0x8000
)

// ShimSpec is the host's macvlan interface on the uplink: its address and
// the container block it routes.
type ShimSpec struct {
	Parent  string
	Address netip.Addr
	Route   netip.Prefix
}

// Links changes the host's network interfaces. The real one speaks
// rtnetlink; tests record what was asked.
type Links interface {
	// ShimUp makes the shim exist as spec says, replacing one that differs.
	ShimUp(spec ShimSpec) error
	// ShimDown removes the shim. A missing shim is not an error.
	ShimDown() error
	// ShimState reports the shim's parent and addresses, ok false if absent.
	ShimState() (parent string, addrs []netip.Prefix, ok bool, err error)
}

// rtnl is Links on the running kernel.
type rtnl struct{ name string }

func newRtnl(name string) Links { return rtnl{name: name} }

func (l rtnl) ShimState() (string, []netip.Prefix, bool, error) {
	ifc, err := net.InterfaceByName(l.name)
	if err != nil {
		return "", nil, false, nil
	}
	parent := ""
	if p, err := linkParent(ifc.Index); err == nil {
		if pi, err := net.InterfaceByIndex(p); err == nil {
			parent = pi.Name
		}
	}
	as, err := ifc.Addrs()
	if err != nil {
		return parent, nil, true, err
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
	return parent, out, true, nil
}

func (l rtnl) ShimDown() error {
	ifc, err := net.InterfaceByName(l.name)
	if err != nil {
		return nil
	}
	msg := ifinfo(ifc.Index, 0, 0)
	return rtnlDo(syscall.RTM_DELLINK, syscall.NLM_F_ACK, msg)
}

func (l rtnl) ShimUp(spec ShimSpec) error {
	parent, err := net.InterfaceByName(spec.Parent)
	if err != nil {
		return fmt.Errorf("uplink %s: %w", spec.Parent, err)
	}
	if p, addrs, ok, err := l.ShimState(); err != nil {
		return err
	} else if ok && (p != spec.Parent || len(addrs) == 0 || addrs[0] != netip.PrefixFrom(spec.Address, 32)) {
		if err := l.ShimDown(); err != nil {
			return fmt.Errorf("remove the old %s: %w", l.name, err)
		}
	}
	if _, err := net.InterfaceByName(l.name); err != nil {
		// ip link add NAME link PARENT type macvlan mode bridge
		info := rtattr(iflaInfoKind, append([]byte("macvlan"), 0))
		mode := make([]byte, 4)
		binary.NativeEndian.PutUint32(mode, macvlanModeBridge)
		info = append(info, rtattrNested(iflaInfoData, rtattr(iflaMacvlanMode, mode))...)
		idx := make([]byte, 4)
		binary.NativeEndian.PutUint32(idx, uint32(parent.Index))
		msg := ifinfo(0, 0, 0)
		msg = append(msg, rtattr(iflaIfname, append([]byte(l.name), 0))...)
		msg = append(msg, rtattr(iflaLink, idx)...)
		msg = append(msg, rtattrNested(iflaLinkinfo, info)...)
		if err := rtnlDo(syscall.RTM_NEWLINK, syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, msg); err != nil {
			return fmt.Errorf("create %s on %s: %w", l.name, spec.Parent, err)
		}
	}
	ifc, err := net.InterfaceByName(l.name)
	if err != nil {
		return err
	}
	// ip addr replace ADDRESS/32 dev NAME
	a4 := spec.Address.As4()
	addr := []byte{syscall.AF_INET, 32, 0, 0, 0, 0, 0, 0}
	binary.NativeEndian.PutUint32(addr[4:], uint32(ifc.Index))
	addr = append(addr, rtattr(ifaLocal, a4[:])...)
	addr = append(addr, rtattr(ifaAddress, a4[:])...)
	if err := rtnlDo(syscall.RTM_NEWADDR, syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, addr); err != nil {
		return fmt.Errorf("address %s on %s: %w", spec.Address, l.name, err)
	}
	// ip link set NAME up
	if err := rtnlDo(syscall.RTM_NEWLINK, syscall.NLM_F_ACK, ifinfo(ifc.Index, syscall.IFF_UP, syscall.IFF_UP)); err != nil {
		return fmt.Errorf("bring %s up: %w", l.name, err)
	}
	// ip route replace RANGE dev NAME scope link src ADDRESS
	dst := spec.Route.Masked().Addr().As4()
	rt := []byte{syscall.AF_INET, byte(spec.Route.Bits()), 0, 0, rtTableMain, rtProtStatic, rtScopeLink, rtnUnicast, 0, 0, 0, 0}
	oif := make([]byte, 4)
	binary.NativeEndian.PutUint32(oif, uint32(ifc.Index))
	rt = append(rt, rtattr(rtaDst, dst[:])...)
	rt = append(rt, rtattr(rtaOif, oif)...)
	rt = append(rt, rtattr(rtaPrefsrc, a4[:])...)
	if err := rtnlDo(syscall.RTM_NEWROUTE, syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, rt); err != nil {
		return fmt.Errorf("route %s via %s: %w", spec.Route, l.name, err)
	}
	return nil
}

// ifinfo is struct ifinfomsg.
func ifinfo(index int, flags, change uint32) []byte {
	b := make([]byte, 16)
	b[0] = syscall.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

func rtattr(typ uint16, val []byte) []byte {
	l := 4 + len(val)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], val)
	return b
}

func rtattrNested(typ uint16, inner []byte) []byte { return rtattr(typ|nlaFNested, inner) }

// rtnlDo sends one request on NETLINK_ROUTE and waits for its answer.
func rtnlDo(typ uint16, flags uint16, body []byte) error {
	_, err := rtnlQuery(typ, flags, body)
	return err
}

// rtnlQuery sends one request and returns the payloads of the messages that
// answer it, up to the kernel's acknowledgement or NLMSG_DONE.
func rtnlQuery(typ uint16, flags uint16, body []byte) ([][]byte, error) {
	return netlinkQuery(syscall.NETLINK_ROUTE, typ, flags, body)
}

// netlinkQuery is rtnlQuery on any netlink protocol.
func netlinkQuery(proto int, typ uint16, flags uint16, body []byte) ([][]byte, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	tv := syscall.Timeval{Sec: 5}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	req := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(req[0:], uint32(16+len(body)))
	binary.NativeEndian.PutUint16(req[4:], typ)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|flags)
	binary.NativeEndian.PutUint32(req[8:], 1)
	req = append(req, body...)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var out [][]byte
	buf := make([]byte, 64<<10)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink receive: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("netlink: %w", err)
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return out, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("netlink: short error message")
				}
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
					return nil, syscall.Errno(-code)
				}
				return out, nil
			default:
				out = append(out, m.Data)
			}
		}
		if flags&syscall.NLM_F_DUMP == 0 && flags&syscall.NLM_F_ACK == 0 && len(out) > 0 {
			return out, nil
		}
	}
}

// linkParent is the IFLA_LINK of an interface: the index of the device a
// macvlan sits on.
func linkParent(index int) (int, error) {
	answers, err := rtnlQuery(syscall.RTM_GETLINK, 0, ifinfo(index, 0, 0))
	if err != nil {
		return 0, err
	}
	for _, a := range answers {
		if len(a) < 16 {
			continue
		}
		parent := 0
		attrs(a[16:], func(typ uint16, val []byte) {
			if typ == iflaLink && len(val) >= 4 {
				parent = int(binary.NativeEndian.Uint32(val))
			}
		})
		if parent != 0 {
			return parent, nil
		}
	}
	return 0, errors.New("no parent link")
}
