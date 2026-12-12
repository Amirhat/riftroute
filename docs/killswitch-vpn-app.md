# Kill switch for a chosen VPN app — design

Status: Phase 1 and 2 built for macOS (the catalog, the source-port
carve-out, `riftroute killswitch app`, Settings' "Your VPN app" and its
status line); waiting for the live test. Phase 0 found WireGuard.app cut by
today's kill switch.

As built, where it differs from below:
- **The sync stays at 3 s**, not 1 s: the existing loop, so a reconnect's
  first packets can be blocked for up to 3 s.
- **"Other…" (any `.app`) isn't built**; only the catalog.
- **No notification when holding starts:** Settings says it.

## What the owner asked for

> If the system's main VPN drops, hold the traffic until it's back. Let me
> choose which VPN it's for: WireGuard, Windscribe, or another. It must not
> confuse the user or cause unexplained outages, and it must stay under
> control.

And the reason RiftRoute has to do it, not the VPN app:

> When their own firewall is on, Windscribe, Nym and the rest block all of
> RiftRoute's routes, profiles and tunnels.

A VPN app's firewall allows only that app's tunnel. RiftRoute's kill switch
already allows what RiftRoute routes outside the VPN:
- its tunnels (never guarded);
- exclude profiles' destinations (the bypass set);
- the LAN and local scopes.

So the goal is this: the VPN app's own firewall off, and RiftRoute's kill
switch working for that app.

## What exists today (internal/killswitch, internal/api/killswitch.go)

- **One block rule per protocol on the physical interfaces:**
  - it covers sockets of regular login accounts (`pfUsers`: uid 500 and up,
    except `nobody` and the unknown-owner `UID_MAX`);
  - it applies to anything outside the allow table (the gateway, the LAN,
    the bypass set, local scopes);
  - it covers every port except the standard VPN ones (UDP
    500/4500/51820/1194, TCP 1194);
  - the anchor only blocks: it never passes.
- **Root and system accounts are never blocked.** That's where most VPNs'
  helpers run.
- **The safety net (`cutsVPN`, `ksStrikes`):** if the rule blocks anything
  while a VPN interface is up, that's the VPN's own connection. The kill
  switch turns itself off and says so (`ksCutNotice`).
- **The gap:** a VPN whose connection is sent from the user's own account,
  on a non-standard port, gets cut. The safety net then gives way, and the
  user is left with no kill switch at all. The README's example is
  Windscribe in WireGuard mode, seen live.

### What the owner's Mac has (2026-12-12, read-only look)

| VPN | Process and user | Today, by reading |
|---|---|---|
| WireGuard.app (connected, `utun4`, the default route) | `WireGuardNetworkExtension` as `amir`, UDP socket `*:63245`, server port 7177 | **unknown**, see Phase 0 |
| Windscribe | `com.windscribe.helper.macos` as root; the app isn't running | IKEv2/OpenVPN: works. WireGuard mode: cut (README) |
| NymVPN | `nym-vpnd` as root | works |
| OpenVPN Connect | `ovpnagent` as root | works |

Why WireGuard.app is "unknown": `pfUsers` deliberately leaves out `UID_MAX`.
pf gives that uid to a packet whose socket owner it can't find, which is
the case for some Network Extension tunnels' outer transport (seen live:
an open-ended range cut a tunnel). `lsof` shows WireGuard's socket owned by
`amir`, but what pf sees for its packets is what counts, and only a live
test can say.

## Phase 0 — measure first (owner's Mac, the owner's sudo)

A script, `scripts/live-killswitch-vpn-test.sh`, run once per VPN:
1. Turn the kill switch on with today's rules.
2. Read whether it stayed on or gave way, and read the anchor's counters.
3. Disconnect the VPN and reconnect it from its own app. Does it come back
   with the kill switch on?
4. While it's down, does `curl` from the user's account fail at once
   ("no route" or "refused")? That's the hold.

Results:
- **WireGuard.app, 2026-12-12: cut.** `on=refused`: the safety net turned
  the kill switch off at once (its packets, from `amir` on UDP port 63245
  to port 7177, were blocked within 2 s). Connectivity was fine before and
  after. So pf does see the extension's socket owner, not `UID_MAX`.
- **NymVPN:** not run yet. All its sockets are root's (`nym-vpnd`), so
  probably not cut.
- **Windscribe (WireGuard mode):** not run yet. The README says cut.

The outcome per VPN:
- **Not cut** (packets owned by root or `UID_MAX`): it works today. The
  only work is the UI's "which VPN" status (Phase 2).
- **Cut:** Phase 1 is for it.

## Phase 1 — let the chosen app's own sockets through (macOS)

### The idea

Address allow-lists fail: Windscribe and Nym pick servers at reconnect
time. A port allow-list fails too: Windscribe uses UDP 443, and opening it
lets every browser's QUIC out.

What's stable is **the app**. So RiftRoute lets through the packets sent
from **the chosen app's sockets**, whatever their destination. It finds
them by their local port:
- every second, the daemon lists sockets with their PIDs (`netstat -anv`,
  which gives the PID of each UDP and TCP socket; checked on the owner's
  Mac: `*.63245` maps to the WireGuard extension's PID);
- it keeps the local ports whose PID's executable belongs to the chosen app;
- it leaves those ports out of the block rules' **source** ports, so pf
  doesn't block them.

### The pf rules (block-only stays)

macOS pf has no `match` or `tag` (it predates them: `match` was a syntax
error on the owner's Mac). So the carve-out goes in the block rule itself,
the way the destination already leaves out the standard VPN ports:

```
block return out on { en0 } proto udp from any port { 0:63244 63246:65535 } to ! <rr_ks_allow> port { … } user { … }
```

- **Still block-only.** The anchor keeps its promise: it never lets through
  anything another firewall blocked.
- **pf expands the port lists into rules:** (app ports + 1) source ranges ×
  the destination ranges (5 for UDP, 2 for TCP). One app port is 14 rules;
  ten are about 80. Fine for pf.
- **On a change, the anchor is reloaded** (`pfctl -a riftroute_ks -f -`):
  an anchor-only load that doesn't touch pf.conf or other anchors.
  - UDP ports change at the VPN's reconnects.
  - TCP ports change with every connection the app opens (Windscribe's API
    calls), so a change is applied at most once a second.

**Proved on the owner's Mac, 2026-12-12** (`scripts/live-pf-tag-test.sh`,
WireGuard.app connected, a test anchor under `com.apple/`), 7/0:
- without the carve-out, 382 of WireGuard's packets were blocked (the
  control);
- with port 63245 carved out:
  - no UDP was blocked, and the user's apps reached the internet through
    WireGuard;
  - the user's traffic sent straight out `en0` was still blocked, and
    counted;
- after reloading the anchor, WireGuard kept going.

### Which processes are "the app"

A built-in catalog, matched by **executable path** (never by process name,
which anyone can choose):

| Choice | Paths |
|---|---|
| WireGuard | `/Applications/WireGuard.app/` (its extension is inside) |
| Windscribe | `/Applications/Windscribe.app/`, `/Library/PrivilegedHelperTools/com.windscribe.helper.macos` |
| NymVPN | `/Applications/NymVPN.app/` |
| OpenVPN Connect | `/Applications/OpenVPN Connect/`, `/Library/Frameworks/OpenVPNConnect.framework/` |
| Other… | one app the user picks (an `.app` path) |

- **The paths are on root-owned volumes.** A user can't plant a process
  there without admin rights, so a malicious app can't claim the
  allowance by name.
- **The executable is read from the kernel** (`proc_pidpath` via `ps -o
  comm=`, or cgo-free sysctl), never from argv.

### What it allows, and the risk

- **Allowed:** everything the chosen app sends from its own sockets.
  - For Windscribe that includes its GUI's API calls (the server list), and
    it needs them to reconnect.
  - It's the app the user chose to trust with all their traffic, so it
    adds no new trust.
- **A port reused by another process:**
  - a local port belongs to one socket at a time (SO_REUSEPORT aside);
  - between the app closing it and the next poll, another app could get it
    and be let out for up to a second.
  - shortcut: one-second poll; upgrade to a kernel event source if it
    matters.
- **The first packets after a reconnect** are blocked until the next poll
  sees the new socket. VPNs retry their handshake, so it costs about a
  second.
- **The safety net stays.** If the chosen app is still being cut (a socket
  RiftRoute couldn't attribute), the kill switch gives way and says so, as
  today.

### The daemon

- A setting `kill_switch_app` (catalog key or `.app` path; empty = today's
  behavior).
- `killswitch.Config` gains `AppPorts{UDP, TCP []uint16}`. `Equal` compares
  them, so `SyncKillSwitch`'s existing re-render picks up changes; no new
  loop. The sync interval drops to 1 s only while an app is chosen.
- The port finder is a pure parser of `netstat -anv` output plus the PID →
  path lookup, unit-tested on captured output.

## Phase 2 — the UI: say which VPN, and whether traffic is held

In Settings → Kill switch:
- **"Protect traffic for: Any VPN (default) / WireGuard / Windscribe /
  NymVPN / OpenVPN Connect / Other…"** Only installed ones are listed.
- **Status line, always in words:**
  - "On — WireGuard is connected; nothing else gets out."
  - "On — holding your apps' traffic: WireGuard is down. It resumes when
    WireGuard reconnects."
  - "Off — it was cutting WireGuard's own connection (…why…)." (the
    existing notice)
- **When traffic is held:**
  - the Dashboard shows the same line, with **Turn off** next to it;
  - the panic button turns it off as today;
  - one desktop notification when holding starts, not one per minute.
- **A hint when the chosen app's own firewall is on.** Windscribe's
  firewall and RiftRoute's routes can't both work. Detecting it reliably is
  out of scope; the Settings text says to turn it off, and why.

"WireGuard is down" needs to know which interface is the chosen app's.
- On macOS a `utun` doesn't name its owner. Shortcut: "the chosen app has
  sockets open AND any non-RiftRoute VPN interface is up" = connected.
- Good enough for the status line; the rules don't depend on it.

## Phase 3 — Linux

Same idea with nftables:
- a set `app_ports` (`udp sport @app_ports accept` before the reject),
  updated in place with `nft add/delete element`;
- PIDs from `/proc/net/{udp,tcp}` inodes → `/proc/<pid>/fd`;
- paths from `/proc/<pid>/exe`.

Later, and only if a Linux user asks.

## Not in scope

- Blocking only the traffic of include profiles when their VPN drops (the
  per-profile "When down" idea). Separate, and smaller, if wanted later.
- Turning the VPN app's own firewall off for the user.
- Windows.
- Telemetry: no new counter keys (the schema is fixed). The existing
  `kill_switch` flag covers it.

## Order of work

1. Phase 0 script; the owner runs it with WireGuard.app, then Windscribe
   (WireGuard mode), then Nym.
2. If any is cut: Phase 1 + 2 on macOS, with tests for the parser, the
   rules and the sync, then a review, then the live test again.
3. If none is cut: Phase 2 alone (the status and the choice), then the
   live test.
