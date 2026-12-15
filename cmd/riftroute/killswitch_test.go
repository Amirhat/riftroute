package main

import (
	"strings"
	"testing"

	"github.com/Amirhat/riftroute/internal/domain"
)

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
