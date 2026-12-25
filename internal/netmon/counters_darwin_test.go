//go:build darwin

package netmon

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func ifinfo2(index uint16, rx, tx uint64) []byte {
	var m unix.IfMsghdr2
	m.Msglen, m.Type, m.Index = unix.SizeofIfMsghdr2, unix.RTM_IFINFO2, index
	m.Data.Ibytes, m.Data.Obytes = rx, tx
	return append([]byte(nil), (*[unix.SizeofIfMsghdr2]byte)(unsafe.Pointer(&m))[:]...)
}

func TestParseIfList2(t *testing.T) {
	other := []byte{8, 0, 5, unix.RTM_NEWMADDR2, 0, 0, 0, 0} // an 8-byte message to skip
	buf := append(append(append([]byte{}, ifinfo2(3, 1, 2)...), other...), ifinfo2(7, 1<<40, 99)...)
	// Misalign the dump on purpose: the parser must copy, not cast.
	buf = append([]byte{0}, buf...)[1:]
	rx, tx, err := parseIfList2(buf, 7)
	if err != nil || rx != 1<<40 || tx != 99 {
		t.Fatalf("got %d/%d %v", rx, tx, err)
	}
	if _, _, err := parseIfList2(buf, 9); err == nil {
		t.Fatal("an absent interface must be an error")
	}
	for _, bad := range [][]byte{nil, {0, 0, 5, unix.RTM_IFINFO2}, {200, 0, 5, unix.RTM_IFINFO2}, ifinfo2(7, 1, 1)[:40]} {
		if _, _, err := parseIfList2(bad, 7); err == nil {
			t.Fatalf("malformed dump %v accepted", bad)
		}
	}
}

func TestIfaceCountersLoopback(t *testing.T) {
	if _, _, err := IfaceCounters("lo0"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := IfaceCounters("nope0"); err == nil {
		t.Fatal("an unknown interface must be an error")
	}
}

func TestRouteMsgMatters(t *testing.T) {
	msg := func(typ byte, flags uint32) []byte {
		b := make([]byte, unix.SizeofRtMsghdr)
		b[0], b[1], b[2], b[3] = byte(len(b)), byte(len(b)>>8), unix.RTM_VERSION, typ
		b[8], b[9], b[10], b[11] = byte(flags), byte(flags>>8), byte(flags>>16), byte(flags>>24)
		return b
	}
	refused := msg(unix.RTM_DELETE, unix.RTF_UP|unix.RTF_HOST|unix.RTF_STATIC)
	refused[24] = byte(unix.EPERM) // rtm_errno
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"route deleted", msg(unix.RTM_DELETE, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC), true},
		{"route added", msg(unix.RTM_ADD, unix.RTF_UP), true},
		{"link change", msg(unix.RTM_IFINFO, 0), true},
		{"address gone", msg(unix.RTM_DELADDR, 0), true},
		{"per-destination clone", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_HOST|unix.RTF_WASCLONED), false},
		{"ARP entry", msg(unix.RTM_DELETE, unix.RTF_UP|unix.RTF_LLINFO), false},
		{"someone's route get", msg(unix.RTM_GET, 0), false},
		{"miss", msg(unix.RTM_MISS, 0), false},
		{"refused request (any user can send these)", refused, false},
		{"length not what was read (a malformed echo)", func() []byte { b := msg(unix.RTM_IFINFO, 0); b[0] = 200; return b }(), false},
		{"runt route message", func() []byte { b := msg(unix.RTM_DELETE, 0)[:20]; b[0], b[1] = 20, 0; return b }(), false},
		{"other version", func() []byte { b := msg(unix.RTM_IFINFO, 0); b[2] = unix.RTM_VERSION + 1; return b }(), false},
		{"runt", []byte{1, 0}, false},
	} {
		if got := routeMsgMatters(c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
