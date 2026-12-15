//go:build darwin || linux

package netmon

import (
	"context"
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// RouteChanges fires (coalesced, never blocking the kernel reader) when the
// routing table, an address or a link changes — read from the kernel's
// routing socket (macOS) or rtnetlink (Linux), so a VPN dropping is seen at
// once rather than at the next poll. The messages are only a hint to look
// again: their content is never trusted. The channel closes when ctx ends or
// the socket fails; nil if it can't be opened. Callers keep polling.
func RouteChanges(ctx context.Context) <-chan struct{} {
	// Under ForkLock, as the net package does: a child exec'd between socket
	// and CloseOnExec (pfctl, openvpn, charon…) would inherit a privileged
	// routing socket.
	syscall.ForkLock.RLock()
	fd, relevant, err := openRouteSocket()
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil
	}
	f := os.NewFile(uintptr(fd), "route-socket") // non-blocking: on the runtime poller, so Close unblocks Read
	out := make(chan struct{}, 1)
	kick := func() {
		select {
		case out <- struct{}{}:
		default:
		}
	}
	go func() {
		<-ctx.Done()
		_ = f.Close()
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 64<<10)
		for {
			n, err := f.Read(buf)
			switch {
			case err == nil:
				if relevant(buf[:n]) {
					kick()
				}
			case errors.Is(err, unix.ENOBUFS):
				kick() // the kernel dropped messages: something changed
			default:
				return // closed (ctx done) or broken: polling carries on
			}
		}
	}()
	return out
}
