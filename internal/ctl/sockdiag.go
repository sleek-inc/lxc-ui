package ctl

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// Which interface a listening socket is bound to (SO_BINDTODEVICE) is not in
// /proc/net/tcp. The kernel reports it over sock_diag, the interface `ss`
// uses. Constants are from linux/sock_diag.h and linux/inet_diag.h.
const (
	netlinkSockDiag   = 4  // NETLINK_SOCK_DIAG
	sockDiagByFamily  = 20 // SOCK_DIAG_BY_FAMILY
	tcpListenState    = 10 // TCP_LISTEN
	inetDiagReqLen    = 56 // struct inet_diag_req_v2
	inetDiagMsgLen    = 72 // struct inet_diag_msg
	inetDiagMsgIfOff  = 40 // inet_diag_msg.id.idiag_if
	inetDiagMsgInoOff = 68 // inet_diag_msg.idiag_inode
)

// sockDiagBoundDevs maps the inode of every listening TCP socket in the host
// network namespace to the index of the interface it is bound to, 0 for
// none.
func sockDiagBoundDevs() (map[uint64]int, error) {
	out := map[uint64]int{}
	for _, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		req := make([]byte, inetDiagReqLen)
		req[0] = family
		req[1] = syscall.IPPROTO_TCP
		binary.NativeEndian.PutUint32(req[4:], 1<<tcpListenState)
		answers, err := netlinkQuery(netlinkSockDiag, sockDiagByFamily, syscall.NLM_F_DUMP, req)
		if err != nil {
			return nil, fmt.Errorf("sock_diag: %w", err)
		}
		if err := parseInetDiag(answers, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseInetDiag(answers [][]byte, out map[uint64]int) error {
	for _, a := range answers {
		if len(a) < inetDiagMsgLen {
			return fmt.Errorf("sock_diag: short message of %d bytes", len(a))
		}
		ino := uint64(binary.NativeEndian.Uint32(a[inetDiagMsgInoOff:]))
		out[ino] = int(binary.NativeEndian.Uint32(a[inetDiagMsgIfOff:]))
	}
	return nil
}
