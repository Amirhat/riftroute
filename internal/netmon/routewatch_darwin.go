//go:build darwin

package netmon

import "golang.org/x/sys/unix"

func openRouteSocket() (int, func([]byte) bool, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	return fd, routeMsgMatters, err
}

// routeMsgMatters skips the routing socket's constant noise (ARP/ND entries,
// the per-destination clones every new connection makes) and what a local
// user can make the kernel echo to every listener: malformed messages and
// refused requests. Some of those still look real (a refused RTM_IFINFO
// carries no error field), so callers also cap how often they act.
func routeMsgMatters(b []byte) bool {
	if len(b) < 4 || int(b[0])|int(b[1])<<8 != len(b) || b[2] != unix.RTM_VERSION { // rtm_msglen, rtm_version
		return false
	}
	switch b[3] { // rtm_type
	case unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		if len(b) < unix.SizeofRtMsghdr || le32(b[24:28]) != 0 { // runt, or rtm_errno: refused, nothing changed
			return false
		}
		return le32(b[8:12])&(unix.RTF_WASCLONED|unix.RTF_LLINFO) == 0 // rtm_flags
	}
	return false
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
