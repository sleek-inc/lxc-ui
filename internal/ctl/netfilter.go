package ctl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The firewall is read straight from the kernel over netlink, the same way
// the nft tool reads it, so the answer is the live ruleset and not a config
// file that may never have been loaded. Constants are from
// linux/netfilter/nf_tables.h and linux/netfilter/nfnetlink.h.
const (
	netlinkNetfilter   = 12 // NETLINK_NETFILTER
	nfnlSubsysNftables = 10 // NFNL_SUBSYS_NFTABLES
	nftMsgNewChain     = 3  // NFT_MSG_NEWCHAIN
	nftMsgGetChain     = 4  // NFT_MSG_GETCHAIN

	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7
	nftaHookNum     = 1

	nlaTypeMask = 0x3fff // strips NLA_F_NESTED and NLA_F_NET_BYTEORDER
)

var (
	nfFamilies = map[uint8]string{1: "inet", 2: "ip", 3: "arp", 5: "netdev", 7: "bridge", 10: "ip6"}
	// Hook numbers of the inet, ip and ip6 families (NF_INET_*).
	nfInetHooks = map[uint32]string{0: "prerouting", 1: "input", 2: "forward", 3: "output", 4: "postrouting", 5: "ingress"}
	nfPolicies  = map[uint32]string{0: "drop", 1: "accept"}
)

// netlinkChains asks the kernel for every nftables chain and returns the
// base chains. It needs CAP_NET_ADMIN.
func netlinkChains() ([]Chain, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	tv := syscall.Timeval{Sec: 5}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	// nlmsghdr (16 bytes) followed by nfgenmsg (4 bytes): family
	// NFPROTO_UNSPEC asks for the chains of every family.
	req := make([]byte, 20)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], nfnlSubsysNftables<<8|nftMsgGetChain)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], 1) // sequence number
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var chains []Chain
	buf := make([]byte, 64<<10)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink receive: %w", err)
		}
		more, done, err := parseChainDump(buf[:n])
		if err != nil {
			return nil, err
		}
		chains = append(chains, more...)
		if done {
			return chains, nil
		}
	}
}

// parseChainDump decodes one datagram of a chain dump. done is true once the
// kernel has sent NLMSG_DONE.
func parseChainDump(b []byte) (chains []Chain, done bool, err error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, false, fmt.Errorf("netlink: %w", err)
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case syscall.NLMSG_DONE:
			return chains, true, nil
		case syscall.NLMSG_ERROR:
			if len(m.Data) < 4 {
				return nil, false, errors.New("netlink: short error message")
			}
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return nil, false, fmt.Errorf("nftables refused the query: %w", syscall.Errno(-code))
			}
			return chains, true, nil
		case nfnlSubsysNftables<<8 | nftMsgNewChain:
			if c, ok := parseChain(m.Data); ok {
				chains = append(chains, c)
			}
		}
	}
	return chains, false, nil
}

// attrs walks a run of netlink attributes.
func attrs(b []byte, fn func(typ uint16, val []byte)) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:]))
		typ := binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask
		if l < 4 || l > len(b) {
			return
		}
		fn(typ, b[4:l])
		l = (l + 3) &^ 3 // attributes are padded to four bytes
		if l > len(b) {
			return
		}
		b = b[l:]
	}
}

func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// parseChain decodes one NFT_MSG_NEWCHAIN payload. Regular chains, which
// have no hook, are skipped.
func parseChain(data []byte) (Chain, bool) {
	if len(data) < 4 {
		return Chain{}, false
	}
	c := Chain{Family: nfFamilies[data[0]]} // nfgenmsg: family, version, res_id
	hooked, policySet := false, false
	var hook, policy uint32
	attrs(data[4:], func(typ uint16, val []byte) {
		switch typ {
		case nftaChainTable:
			c.Table = cstring(val)
		case nftaChainName:
			c.Name = cstring(val)
		case nftaChainType:
			c.Type = cstring(val)
		case nftaChainPolicy:
			if len(val) >= 4 {
				policy, policySet = binary.BigEndian.Uint32(val), true
			}
		case nftaChainHook:
			attrs(val, func(t uint16, v []byte) {
				if t == nftaHookNum && len(v) >= 4 {
					hook, hooked = binary.BigEndian.Uint32(v), true
				}
			})
		}
	})
	if !hooked || c.Family == "" {
		return Chain{}, false
	}
	if c.Family == "inet" || c.Family == "ip" || c.Family == "ip6" {
		c.Hook = nfInetHooks[hook]
	} else {
		c.Hook = fmt.Sprintf("hook%d", hook)
	}
	if policySet {
		c.Policy = nfPolicies[policy]
	}
	return c, true
}

// inputDropped reports whether inbound traffic to the host is dropped by
// default: some filter chain on the input hook has policy drop, for both
// IPv4 and IPv6. A packet has to pass every chain on a hook, so one dropping
// chain is enough whatever the others say.
func inputDropped(chains []Chain) (bool, string) {
	v4, v6 := false, false
	for _, c := range chains {
		if c.Hook != "input" || c.Type != "filter" || c.Policy != "drop" {
			continue
		}
		switch c.Family {
		case "inet":
			v4, v6 = true, true
		case "ip":
			v4 = true
		case "ip6":
			v6 = true
		}
	}
	switch {
	case v4 && v6:
		return true, ""
	case v4:
		return false, "IPv6 input is not dropped by default"
	case v6:
		return false, "IPv4 input is not dropped by default"
	}
	return false, "no filter chain on the input hook has policy drop"
}
