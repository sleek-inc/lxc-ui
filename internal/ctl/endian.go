package ctl

import "unsafe"

// nativeLittleEndian reports the byte order procfs and netlink use here.
var nativeLittleEndian = func() bool {
	x := uint16(1)
	return *(*byte)(unsafe.Pointer(&x)) == 1
}()
