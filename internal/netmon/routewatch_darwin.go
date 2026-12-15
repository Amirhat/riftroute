//go:build darwin

package netmon

import "golang.org/x/sys/unix"

func openRouteSocket() (int, func([]byte) bool, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	return fd, routeMsgMatters, err
}

// routeMsgMatters skips the routing socket's constant noise: ARP/ND entries
// and the per-destination clones every new connection makes.
func routeMsgMatters(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch b[3] { // rtm_type
	case unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		if len(b) < 12 {
			return true
		}
		flags := uint32(b[8]) | uint32(b[9])<<8 | uint32(b[10])<<16 | uint32(b[11])<<24 // rtm_flags
		return flags&(unix.RTF_WASCLONED|unix.RTF_LLINFO) == 0
	}
	return false
}
