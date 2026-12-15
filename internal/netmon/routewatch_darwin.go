//go:build darwin

package netmon

import "golang.org/x/sys/unix"

func openRouteSocket() (int, func([]byte) bool, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	return fd, routeMsgMatters, err
}

// routeMsgMatters skips the routing socket's constant noise: ARP/ND entries,
// the per-destination clones every new connection makes, and requests the
// kernel refused — echoed to every listener, so any local user could send a
// stream of them.
func routeMsgMatters(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch b[3] { // rtm_type
	case unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		if len(b) < 28 {
			return true
		}
		flags := le32(b[8:12])   // rtm_flags
		if le32(b[24:28]) != 0 { // rtm_errno: rejected, nothing changed
			return false
		}
		return flags&(unix.RTF_WASCLONED|unix.RTF_LLINFO) == 0
	}
	return false
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
