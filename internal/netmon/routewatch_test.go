//go:build darwin || linux

package netmon

import (
	"context"
	"testing"
	"time"
)

// The watcher opens without privileges and goes away with its context, so
// the daemon never leaks the socket or its goroutines.
func TestRouteChangesClosesWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := RouteChanges(ctx)
	if ch == nil {
		t.Skip("routing socket unavailable in this sandbox")
	}
	cancel()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("channel still open after the context ended")
		}
	}
}
