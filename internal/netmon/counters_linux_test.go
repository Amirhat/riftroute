//go:build linux

package netmon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSysfsCounters(t *testing.T) {
	root := t.TempDir()
	stats := filepath.Join(root, "wg0", "statistics")
	if err := os.MkdirAll(stats, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stats, "rx_bytes"), []byte("1099511627776\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stats, "tx_bytes"), []byte("42\n"), 0o644)
	if rx, tx, err := sysfsCounters(root, "wg0"); err != nil || rx != 1<<40 || tx != 42 {
		t.Fatalf("got %d/%d %v", rx, tx, err)
	}
	// The name becomes a path: nothing may climb out of root.
	for _, bad := range []string{"", ".", "..", "../x", "wg0/../../etc", "a\x00b", "nope"} {
		if _, _, err := sysfsCounters(root, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestIfaceCountersLoopback(t *testing.T) {
	if _, _, err := IfaceCounters("lo"); err != nil {
		t.Fatal(err)
	}
}
