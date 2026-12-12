package domain

import "time"

// DaemonStatus is the daemon's self-reported health.
type DaemonStatus string

const (
	DaemonOK       DaemonStatus = "ok"
	DaemonDegraded DaemonStatus = "degraded"
)

// Health is the daemon's health and identity, surfaced in `status` and the
// dashboard (and designed to paste into bug reports — spec §16).
type Health struct {
	Daemon        DaemonStatus `json:"daemon"`
	Reason        string       `json:"reason,omitempty"`
	Version       string       `json:"version"`
	Provider      string       `json:"provider"` // "fake" | "macos" | "linux" | "unsupported"
	UptimeSeconds int64        `json:"uptime_seconds"`
	PID           int          `json:"pid"`
	// Build identifies the running daemon binary (commit, commit time, dirty).
	Build BuildInfo `json:"build"`
	// Binary is the executable the daemon was started from.
	Binary    string    `json:"binary,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// RestartRequired is set when a different build now sits at Binary than the
	// one running — installed, but the old process is still serving.
	RestartRequired bool   `json:"restart_required,omitempty"`
	RestartReason   string `json:"restart_reason,omitempty"`
	// SchemaVersion is the database schema version on disk.
	SchemaVersion int `json:"schema_version,omitempty"`
}

// VPNStatus summarizes detected tunnels.
type VPNStatus struct {
	Active     bool     `json:"active"`
	Interfaces []string `json:"interfaces"`
}

// ProfileStatus is a profile summary for the aggregate state view.
type ProfileStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Mode      Mode   `json:"mode"`
	RuleCount int    `json:"rule_count"`
	// Applied indicates the profile's routes are currently installed.
	Applied bool `json:"applied"`
}

// DriftStatus indicates whether reconciliation is pending (desired != actual).
type DriftStatus struct {
	Pending bool `json:"pending"`
	Adds    int  `json:"adds"`
	Dels    int  `json:"dels"`
	// Reason is set when the desired state itself cannot be computed (e.g. an
	// include profile with no live tunnel). Pending is true in that case: the
	// dashboard must show attention-needed, never a false "in sync", while the
	// installed rules keep fail-safing (include traffic blackholes rather than
	// leaking to the physical path).
	Reason string `json:"reason,omitempty"`
	// Missing: routes RiftRoute installed that the kernel no longer holds —
	// another program removed them. They're in Adds: an apply puts them back.
	Missing int `json:"missing,omitempty"`
	// Held: routes another program keeps removing, which RiftRoute stopped
	// putting back for now (not in Adds).
	Held []HeldRoute `json:"held,omitempty"`
	// Taken: routes whose destination another program's route now holds.
	// RiftRoute never replaces a route it didn't make; once that one goes,
	// they're put back (not in Adds).
	Taken []Route `json:"taken,omitempty"`
}

// HeldRoute is a route RiftRoute stopped putting back until Until: another
// program removed it again and again.
type HeldRoute struct {
	Route Route     `json:"route"`
	Until time.Time `json:"until"`
}

// State is the aggregate returned by GET /state — the single source the UI and
// CLI render (spec §11). It is intentionally a flat snapshot so a client can
// render the dashboard from one read.
type State struct {
	Health            Health          `json:"health"`
	Capabilities      Capabilities    `json:"capabilities"`
	VPN               VPNStatus       `json:"vpn"`
	Interfaces        []Iface         `json:"interfaces"`
	Defaults          []DefaultRoute  `json:"defaults"`
	DNS               DNSState        `json:"dns"`
	Profiles          []ProfileStatus `json:"profiles"`
	Drift             DriftStatus     `json:"drift"`
	ManagedRouteCount int             `json:"managed_route_count"`
	// ManagedRuleCount counts owned policy rules (Linux ip rules / macOS PF
	// route-to rules) — the other half of "what RiftRoute installed", so a
	// per-app-only profile doesn't read as "0 managed".
	ManagedRuleCount int `json:"managed_rule_count"`
	// AutoApply reports whether the daemon reconciles automatically on network
	// changes (spec §6 v1 / §10 settings.auto_apply_on_change).
	AutoApply bool `json:"auto_apply"`
	// KillSwitch reports whether egress is currently fenced to the tunnel.
	KillSwitch bool `json:"kill_switch"`
	// KillSwitchNotice explains why the daemon turned the kill switch off by
	// itself (it was cutting the VPN's own connection). Cleared on the next
	// explicit on/off.
	KillSwitchNotice string `json:"kill_switch_notice,omitempty"`
	// KillSwitchApp is the VPN app whose own connection the kill switch lets
	// out (its key, "" = none), and KillSwitchApps the ones installed here.
	KillSwitchApp  string          `json:"kill_switch_app,omitempty"`
	KillSwitchApps []KillSwitchApp `json:"kill_switch_apps,omitempty"`
	// Preferences are the user's update/telemetry choices.
	Preferences Preferences `json:"preferences"`
	// Update is the updater's status (nil on daemons without one).
	Update *UpdateStatus `json:"update,omitempty"`
	// Tailscale is a Tailscale running beside RiftRoute, as the kernel shows
	// it (nil: none).
	Tailscale *TailscaleStatus `json:"tailscale,omitempty"`
	// TelemetryNotice: telemetry is on and the user hasn't been told yet —
	// the app shows its notice (POST /telemetry/notice marks it seen).
	TelemetryNotice bool `json:"telemetry_notice,omitempty"`
	// Tunnels are the VPN connections RiftRoute runs itself.
	Tunnels     []TunnelStatus `json:"tunnels,omitempty"`
	GeneratedAt time.Time      `json:"generated_at"`
}

// TailscaleStatus is a Tailscale running beside RiftRoute, as the kernel
// shows it (docs/tailscale.md). RiftRoute never runs or changes it: it keeps
// out of its way.
type TailscaleStatus struct {
	Iface string `json:"iface"`
	// ExitNode: its exit node is on — what nothing else routes goes to it.
	ExitNode bool `json:"exit_node"`
	// Networks are what it routes (its own ranges, the tailnet's subnets),
	// left to it by RiftRoute's profiles and tunnels.
	Networks []string `json:"networks"`
}

// KillSwitchApp is a VPN app the kill switch can let out (killswitch.Apps).
type KillSwitchApp struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}
