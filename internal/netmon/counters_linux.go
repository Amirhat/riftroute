//go:build linux

package netmon

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// IfaceCounters returns the bytes an interface has received and sent.
func IfaceCounters(name string) (rx, tx uint64, err error) {
	return sysfsCounters("/sys/class/net", name)
}

func sysfsCounters(root, name string) (rx, tx uint64, err error) {
	// The name becomes a path: never let it climb out of root.
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return 0, 0, fmt.Errorf("bad interface name %q", name)
	}
	read := func(f string) (uint64, error) {
		b, err := os.ReadFile(filepath.Join(root, name, "statistics", f))
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	if rx, err = read("rx_bytes"); err != nil {
		return 0, 0, err
	}
	if tx, err = read("tx_bytes"); err != nil {
		return 0, 0, err
	}
	return rx, tx, nil
}
