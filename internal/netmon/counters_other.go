//go:build !darwin && !linux

package netmon

import (
	"context"
	"errors"
)

// IfaceCounters is unsupported here: stall detection stays off.
func IfaceCounters(string) (rx, tx uint64, err error) {
	return 0, 0, errors.New("interface counters unsupported on this OS")
}

// RouteChanges is unsupported here (nil: never fires); callers poll.
func RouteChanges(context.Context) <-chan struct{} { return nil }
