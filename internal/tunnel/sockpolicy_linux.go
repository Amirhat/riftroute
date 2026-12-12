//go:build linux

package tunnel

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// requireESP gives an L2TP socket policies of its own, both ways: ESP, in
// transport mode, required, for the CHILD_SA charon installed (reqid). The
// kernel enforces them whatever happens to charon's trap policies: with no
// SA (charon stopped, its policies gone with it) a packet is dropped, never
// sent in the clear, and a plain one from the server isn't taken.
func requireESP(fd uintptr, reqid uint32, v6 bool) error {
	level, opt, family := unix.SOL_IP, unix.IP_XFRM_POLICY, uint16(unix.AF_INET)
	if v6 {
		level, opt, family = unix.SOL_IPV6, unix.IPV6_XFRM_POLICY, unix.AF_INET6
	}
	for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyOut} {
		if err := unix.SetsockoptString(int(fd), level, opt, string(xfrmESPPolicy(dir, reqid, family))); err != nil {
			return err
		}
	}
	return nil
}

// noWait makes the socket's writes never wait. With the policy above and no
// SA (one deleted, an acquire pending), a send gets EAGAIN, and Go would park
// the writer until a packet arrives, which may be never (the server gone):
// the session would freeze with its timers. So a send that can't go now is a
// lost packet, as under charon's trap policy: L2TP retransmits, and each
// later send asks charon for an SA again.
func noWait(c net.Conn) (net.Conn, error) {
	u, ok := c.(*net.UDPConn)
	if !ok {
		return c, nil
	}
	rc, err := u.SyscallConn()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return dropConn{u, rc}, nil
}

type dropConn struct {
	*net.UDPConn
	rc syscall.RawConn
}

func (c dropConn) Write(b []byte) (int, error) {
	var n int
	var werr error
	if err := c.rc.Write(func(fd uintptr) bool {
		n, werr = unix.Write(int(fd), b)
		return true // never wait for writability
	}); err != nil {
		return 0, err
	}
	if werr == unix.EAGAIN {
		return len(b), nil
	}
	if werr != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: werr}
	}
	return n, nil
}

const (
	xfrmPolicyIn  = 0
	xfrmPolicyOut = 1
	xfrmInf       = ^uint64(0)
)

// xfrmESPPolicy is a struct xfrm_userpolicy_info (168 bytes on the 64-bit
// targets RiftRoute builds) followed by one struct xfrm_user_tmpl (64):
// the selector is the socket's own; the template is ESP, transport mode,
// not optional, this reqid, any algorithm.
func xfrmESPPolicy(dir uint8, reqid uint32, family uint16) []byte {
	b := make([]byte, 168+64)
	ne := binary.NativeEndian
	ne.PutUint16(b[40:], family) // sel.family
	for i := range 4 {           // lft: no byte or packet limits
		ne.PutUint64(b[56+8*i:], xfrmInf)
	}
	b[160] = dir // dir; action (161) 0: allow, through the template
	t := b[168:]
	t[20] = unix.IPPROTO_ESP     // id.proto (daddr, spi: any)
	ne.PutUint16(t[24:], family) // family
	ne.PutUint32(t[44:], reqid)  // reqid
	// mode (48) 0: transport; share (49) 0: any; optional (50) 0: required.
	ne.PutUint32(t[52:], ^uint32(0)) // aalgos
	ne.PutUint32(t[56:], ^uint32(0)) // ealgos
	ne.PutUint32(t[60:], ^uint32(0)) // calgos
	return b
}
