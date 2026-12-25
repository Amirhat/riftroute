package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/spf13/cobra"
)

func killswitchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "killswitch",
		Short: "Keep your apps' traffic inside the VPN tunnel so it can't leak if the VPN drops",
		Long: "While on, processes of regular login accounts (your apps) reach the internet only\n" +
			"through a VPN tunnel, the LAN, or destinations your exclude profiles route around\n" +
			"the VPN. Root and system accounts are never blocked, so VPN clients' privileged\n" +
			"helpers can always reconnect; standard VPN ports stay open. Not blocked: system\n" +
			"services (including the OS resolver's DNS lookups) and forwarded traffic (VMs).\n" +
			"The choice is saved and restored after a restart; `riftroute panic` turns it off.\n\n" +
			"Modes (--mode):\n" +
			"  always   block whenever it's on (default)\n" +
			"  on-drop  block only while the main VPN is down or its traffic has stalled. For a\n" +
			"           VPN whose own connection runs as your user (Windscribe in WireGuard mode)\n" +
			"           with that VPN's firewall off: nothing is blocked while it works. It reacts\n" +
			"           to the VPN's routes vanishing at once, but only while the RiftRoute\n" +
			"           service runs. While the VPN is up it doesn't stop IPv6 or apps going\n" +
			"           around it. While it blocks, such a VPN reconnects only on a standard\n" +
			"           VPN port: pick UDP 1194 or 51820 in the VPN app.",
	}
	cmd.AddCommand(
		killswitchToggleCmd("on", true),
		killswitchToggleCmd("off", false),
		killswitchStatusCmd(),
	)
	return cmd
}

func killswitchToggleCmd(use string, on bool) *cobra.Command {
	short := "Disable the kill switch"
	if on {
		short = "Enable the kill switch"
	}
	var mode string
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, err := parseKillSwitchMode(mode)
			if err != nil {
				return err
			}
			if m != "" {
				// A service from before modes ignores the mode and would
				// block all the time: refuse before changing anything.
				st, err := client().State(cmd.Context())
				if err != nil {
					return err
				}
				if st.KillSwitchMode == "" {
					return errors.New("the RiftRoute service predates kill switch modes and would ignore --mode; " +
						"update it first (sudo riftroute daemon install), or leave --mode out")
				}
			}
			if _, err := client().SetKillSwitch(cmd.Context(), on, m); err != nil {
				return err
			}
			st, err := client().State(cmd.Context())
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), killSwitchLine(st))
			if st.KillSwitchNotice != "" {
				fmt.Fprintln(cmd.OutOrStdout(), st.KillSwitchNotice)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "", "always | on-drop (default: keep the current mode)")
	return cmd
}

// parseKillSwitchMode accepts the CLI spelling (on-drop) and the API's.
func parseKillSwitchMode(v string) (domain.KillSwitchMode, error) {
	m := domain.KillSwitchMode(strings.ReplaceAll(v, "-", "_"))
	if v == "" || m.Valid() {
		return m, nil
	}
	return "", fmt.Errorf("unknown kill switch mode %q (want always or on-drop)", v)
}

// killSwitchLine: "kill switch: ON (on-drop, watching the VPN)".
func killSwitchLine(st domain.State) string {
	line := "kill switch: " + onoff(st.KillSwitch)
	switch {
	case st.KillSwitchMode == domain.KillSwitchOnDrop && st.KillSwitch && st.KillSwitchBlocking:
		line += " (on-drop, blocking: the VPN is down)"
	case st.KillSwitchMode == domain.KillSwitchOnDrop && st.KillSwitch:
		line += " (on-drop, watching the VPN)"
	case st.KillSwitchMode == domain.KillSwitchOnDrop:
		line += " (mode: on-drop)"
	case st.KillSwitchMode == domain.KillSwitchAlways && st.KillSwitch && !st.KillSwitchBlocking:
		line += " (not in force right now: putting its rules back)"
	}
	return line
}

func killswitchStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show kill switch status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := client().State(cmd.Context())
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(cmd.OutOrStdout(), map[string]any{"kill_switch": st.KillSwitch,
					"mode": st.KillSwitchMode, "blocking": st.KillSwitchBlocking})
			}
			fmt.Fprintln(cmd.OutOrStdout(), killSwitchLine(st))
			if st.KillSwitchNotice != "" {
				fmt.Fprintln(cmd.OutOrStdout(), st.KillSwitchNotice)
			}
			return nil
		},
	}
}

func onoff(b bool) string {
	if b {
		return "ON"
	}
	return "off"
}
