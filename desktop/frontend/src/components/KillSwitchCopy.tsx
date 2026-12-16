// One accurate description of the kill switch, shared by Settings and
// Diagnostics (see internal/killswitch for the rules it describes).
import type { KillSwitchMode, State } from '../types'

export const KILL_SWITCH_SHORT =
  'Your apps reach the internet only through the VPN tunnel — if it drops, they are cut off instead of leaking. VPN clients can still reconnect.'

export function KillSwitchConfirmMessage() {
  return (
    <>
      <span className="block">
        While on, apps you run reach the internet only through a VPN tunnel, your local network, or destinations your
        profiles send around the VPN. If the VPN drops, they are cut off until it reconnects. It stays on across restarts
        and while the RiftRoute service is stopped; Panic turns it off.
      </span>
      <span className="mt-2 block">
        Never blocked: VPN helpers running as administrator (most desktop VPNs, macOS IKEv2), standard VPN ports, system
        services — so the system resolver’s DNS lookups can still leave outside the tunnel — and bridged virtual machines
        or Internet Sharing. Apps that share your Mac’s connection (Docker Desktop, most VMs using NAT) count as your
        apps. A network extension running as administrator (such as a corporate proxy) can carry apps’ traffic around it.
      </span>
      <span className="mt-2 block">
        Some VPN apps send their own connection from your user account (for example Windscribe in WireGuard mode), which
        blocking all the time would cut. With “Block when the VPN drops”, nothing is blocked while your VPN works, so you
        can turn that VPN’s own firewall off: when the VPN drops or stops passing traffic, apps are cut off until it’s
        back. It watches while the RiftRoute service runs. In “Always” mode, if RiftRoute sees the block cutting your
        VPN, it switches to “Block when the VPN drops” and tells you. While it blocks, a VPN app running as your user
        reconnects only on standard VPN ports, and hotel or café login pages are out of reach.
      </span>
    </>
  )
}

export const KILL_SWITCH_MODE_OPTIONS: { value: KillSwitchMode; label: string; help: string; recommended?: boolean }[] = [
  {
    value: 'always',
    label: 'Always block',
    help: 'Apps reach the internet only through a VPN tunnel, all the time — even while the VPN is connected, and while the RiftRoute service is stopped.',
    recommended: true,
  },
  {
    value: 'on_drop',
    label: 'Block when the VPN drops',
    help: 'Nothing is blocked while your VPN works. The moment it drops or stops passing traffic, apps are cut off until it’s back. For a VPN whose own connection runs as your user (Windscribe in WireGuard mode) with its own firewall off. While the VPN is up it doesn’t stop IPv6 or apps going around it, and it watches only while the RiftRoute service runs. While it blocks, such a VPN reconnects only on a standard VPN port: pick UDP 1194 or 51820 in the VPN app.',
  },
]

// killSwitchStatus: what an on kill switch is doing right now, when the
// toggle doesn't say it all (null otherwise, and for daemons without modes).
export function killSwitchStatus(s: Pick<State, 'kill_switch' | 'kill_switch_mode' | 'kill_switch_blocking'>): string | null {
  if (!s.kill_switch || !s.kill_switch_mode) return null
  if (s.kill_switch_mode === 'always') {
    return s.kill_switch_blocking
      ? null
      : 'Not blocking right now: RiftRoute is putting its rules back (no network yet, or another firewall reloaded them).'
  }
  return s.kill_switch_blocking
    ? 'Blocking now: your VPN is down or not passing traffic. Apps reach the internet again once it’s back.'
    : 'Watching your VPN: nothing is blocked while it works.'
}

// killSwitchAlarming: the status is worth a warning color — on_drop blocking
// (apps are cut off), or always mode not in force (apps could leak).
export function killSwitchAlarming(s: Pick<State, 'kill_switch_mode' | 'kill_switch_blocking'>): boolean {
  return s.kill_switch_mode === 'on_drop' ? !!s.kill_switch_blocking : !s.kill_switch_blocking
}
