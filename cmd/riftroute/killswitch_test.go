package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Amirhat/riftroute/internal/domain"
)

// A service from before modes would ignore --mode and block all the time:
// the CLI refuses before changing anything.
func TestKillSwitchModeRefusedByAnOldService(t *testing.T) {
	dir, err := os.MkdirTemp("", "rr") // short: unix socket paths cap at 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/state":
			_, _ = w.Write([]byte(`{"kill_switch":false}`)) // no kill_switch_mode: an old service
		case "/killswitch":
			posts.Add(1)
			_, _ = w.Write([]byte(`{"kill_switch":true}`))
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	_, _, err = runCLI(t, sock, "", "killswitch", "on", "--mode", "on-drop")
	if err == nil || !strings.Contains(err.Error(), "predates kill switch modes") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if n := posts.Load(); n != 0 {
		t.Fatalf("the old service was asked to change the kill switch %d time(s)", n)
	}
	if _, _, err := runCLI(t, sock, "", "killswitch", "on"); err != nil || posts.Load() != 1 {
		t.Fatalf("without --mode it must still work: err=%v posts=%d", err, posts.Load())
	}
}

func TestParseKillSwitchMode(t *testing.T) {
	for in, want := range map[string]domain.KillSwitchMode{
		"": "", "always": domain.KillSwitchAlways, "on-drop": domain.KillSwitchOnDrop, "on_drop": domain.KillSwitchOnDrop,
	} {
		if got, err := parseKillSwitchMode(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"never", "ON-DROP", "on drop", "-"} {
		if _, err := parseKillSwitchMode(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestKillSwitchLine(t *testing.T) {
	for _, c := range []struct {
		st   domain.State
		want string
	}{
		{domain.State{KillSwitch: true}, "kill switch: ON"},
		{domain.State{KillSwitch: true, KillSwitchMode: domain.KillSwitchAlways, KillSwitchBlocking: true}, "kill switch: ON"},
		{domain.State{KillSwitch: true, KillSwitchMode: domain.KillSwitchOnDrop}, "watching the VPN"},
		{domain.State{KillSwitch: true, KillSwitchMode: domain.KillSwitchOnDrop, KillSwitchBlocking: true}, "blocking: the VPN is down"},
		{domain.State{KillSwitchMode: domain.KillSwitchOnDrop}, "kill switch: off (mode: on-drop)"},
		{domain.State{KillSwitch: true, KillSwitchMode: domain.KillSwitchAlways}, "ON (not in force right now: putting its rules back)"},
	} {
		if got := killSwitchLine(c.st); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want it to contain %q", c.st, got, c.want)
		}
	}
	// A daemon without modes sends neither: no suffix it can't back up.
	if got := killSwitchLine(domain.State{KillSwitch: true}); got != "kill switch: ON" {
		t.Errorf("old daemon: %q", got)
	}
}
