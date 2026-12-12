package main

import (
	"fmt"
	"strings"

	"github.com/Amirhat/riftroute/internal/killswitch"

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
			"A VPN app whose own connection runs as your account (WireGuard.app, Windscribe in\n" +
			"WireGuard mode) is cut by it: name that app with `riftroute killswitch app` so its\n" +
			"own connection gets out (macOS).",
	}
	cmd.AddCommand(
		killswitchToggleCmd("on", true),
		killswitchToggleCmd("off", false),
		killswitchStatusCmd(),
		killswitchAppCmd(),
	)
	return cmd
}

func killswitchToggleCmd(use string, on bool) *cobra.Command {
	short := "Disable the kill switch"
	if on {
		short = "Enable the kill switch"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			enabled, err := client().SetKillSwitch(cmd.Context(), on)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "kill switch: %s\n", onoff(enabled))
			return nil
		},
	}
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
				return printJSON(cmd.OutOrStdout(), map[string]any{"kill_switch": st.KillSwitch, "kill_switch_app": st.KillSwitchApp})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "kill switch: %s\n", onoff(st.KillSwitch))
			if app, ok := killswitch.AppByKey(st.KillSwitchApp); ok {
				fmt.Fprintf(cmd.OutOrStdout(), "lets out: %s's own connection\n", app.Name)
			}
			return nil
		},
	}
}

func killswitchAppCmd() *cobra.Command {
	var keys []string
	for _, a := range killswitch.Apps {
		keys = append(keys, a.Key)
	}
	return &cobra.Command{
		Use:   "app <" + strings.Join(keys, "|") + "|none>",
		Short: "Let a VPN app's own connection through the kill switch (macOS)",
		Long: "The kill switch blocks your account's traffic outside a tunnel, so a VPN app whose own\n" +
			"connection runs as your account is cut, and the kill switch then turns itself off.\n" +
			"Naming the app lets its own sockets out, to whatever server it picks; everything\n" +
			"else of yours stays held while it's down. Turn the app's own firewall off: it\n" +
			"blocks RiftRoute's routes, profiles and tunnels.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]
			if key == "none" {
				key = ""
			} else if _, ok := killswitch.AppByKey(key); !ok {
				return fmt.Errorf("unknown VPN app %q (one of: %s, none)", key, strings.Join(keys, ", "))
			}
			if err := client().SetKillSwitchApp(cmd.Context(), key); err != nil {
				return err
			}
			if key == "" {
				fmt.Fprintln(cmd.OutOrStdout(), "kill switch: no VPN app let out")
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "kill switch: lets %s's own connection out\n", key)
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
