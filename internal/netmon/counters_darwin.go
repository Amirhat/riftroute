//go:build darwin

package netmon

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// IfaceCounters returns the bytes an interface has received and sent (the
// kernel's if_data64, read by sysctl, no exec). macOS may hand them back
// wrapped at 32 bits (seen for an unprivileged caller): callers must treat a
// counter going backwards as a restart, never as traffic.
func IfaceCounters(name string) (rx, tx uint64, err error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, 0, err
	}
	b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBType(unix.NET_RT_IFLIST2), ifc.Index)
	if err != nil {
		return 0, 0, err
	}
	return parseIfList2(b, ifc.Index)
}

// parseIfList2 finds index's RTM_IFINFO2 message in a NET_RT_IFLIST2 dump.
func parseIfList2(b []byte, index int) (rx, tx uint64, err error) {
	for len(b) >= 4 {
		n := int(b[0]) | int(b[1])<<8 // ifm_msglen (darwin is little-endian)
		if n < 4 || n > len(b) {
			break
		}
		if b[3] == unix.RTM_IFINFO2 && n >= unix.SizeofIfMsghdr2 {
			var m unix.IfMsghdr2 // copied, not cast: the dump isn't 8-byte aligned
			copy((*[unix.SizeofIfMsghdr2]byte)(unsafe.Pointer(&m))[:], b)
			if int(m.Index) == index {
				return m.Data.Ibytes, m.Data.Obytes, nil
			}
		}
		b = b[n:]
	}
	return 0, 0, fmt.Errorf("no counters for interface index %d", index)
}
