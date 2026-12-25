# Changelog

All notable changes to RiftRoute are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **The kill switch turned itself off when the VPN dropped.** On macOS it
  counted any interface named `utun` as "a VPN is up", and macOS always has
  system utuns up. So when your VPN dropped, the apps it then blocked looked
  like the VPN's own connection being cut, and within seconds it switched
  itself off ("your VPN's own connection runs as your user account"), which
  is exactly when it was needed. It now goes by the main VPN's catch-all
  route: blocked traffic while that's gone is leaks stopped, never a reason to
  let go. Blocked IPv6 the VPN doesn't carry (a dual-stack network, a VPN
  routing only IPv4) no longer counts as the VPN's own connection either.
- **Picking a kill switch mode could turn it off** while its rules were being
  put back (at boot, or after another firewall reloaded pf). "On" is now your
  choice; Settings and `killswitch status` say when it isn't in force yet.

### Added
- **Kill switch mode: block when the VPN drops** (Settings, or
  `riftroute killswitch on --mode on-drop`). Nothing is blocked while your VPN
  works, so a VPN whose own connection runs as your user account (Windscribe
  in WireGuard mode) is never cut, and you can turn that VPN's own firewall
  off, which otherwise breaks your profiles and tunnels. RiftRoute watches the
  VPN instead: the moment its routes vanish (seen on the kernel's routing
  socket, not at the next poll) or its traffic stalls (sending with nothing
  coming back for 20 seconds), your apps are cut off until it's back, while
  your profiles' destinations, your tunnels and the LAN keep working. It
  watches while the RiftRoute service runs. A stall block that catches the
  VPN's own reconnection lets it through rather than lock it out; a real drop
  never does. Blocking all the time ("always") stays the default; when it
  sees itself cutting your VPN (blocking what the VPN carries while the VPN
  goes silent) it now switches to this mode until you next turn it on, pick a
  mode, or the service restarts, instead of turning off.

## [0.10.1] — 2026-12-12

### Added
- **Type in an L2TP/IPsec or IKEv2 connection** in the app, without a
  file. Beside "Choose a file…" on the Tunnels page:
  - **L2TP/IPsec:** the server and the IPsec pre-shared key (or no IPsec).
  - **IKEv2:** the server, its identity, and the login: a username and
    password, or a pre-shared key.
  The app writes the same file or profile you'd otherwise choose, and the
  daemon checks it the same way. A certificate login, a private CA, or
  IKEv2 encryption other than the defaults (AES-256, SHA2-256, MODP-2048)
  still takes the server's own file.

## [0.10.0] — 2026-11-24

L2TP/IPsec tunnels, next to your main VPN or carrying all traffic.

### Added
- **L2TP/IPsec tunnels.** Import a configuration profile with an L2TP VPN,
  or RiftRoute's own `[L2TP]` file (the server and the IPsec key or
  certificate, so nothing secret goes on a command line), and it runs next
  to your main VPN like the other tunnels, or carries all traffic. L2TP and
  PPP run inside the daemon; IPsec, in transport mode, is strongSwan's
  `charon` (shipped with RiftRoute on macOS; your distribution's
  `charon-systemd` on Linux), one for every tunnel. Its packets never leave
  unencrypted while an SA is renegotiated, and the session stops the moment
  charon does; on Linux the L2TP socket also requires ESP itself (a
  per-socket policy the kernel enforces), even if charon's policies are
  wiped from outside. The server's login
  methods: MS-CHAPv2 (whose server must prove it knows the password),
  CHAP, and PAP only under IPsec. A login the server rejects isn't tried
  again and again, and a wrong pre-shared key says so. L2TP without IPsec
  runs only when the file says `IPsec = none`, with a warning.

### Changed
- **The record that a tunnel's login has worked** (kept so a rejected
  login isn't retried and retried) is a password hash now (scrypt). One
  kept by an older version no longer matches: until an IKEv2 tunnel's
  login connects once more, a rejection of it is treated as a new login's.

## [0.9.0] — 2026-11-12

A tunnel can carry all your traffic, like an ordinary VPN, except what's
routed elsewhere on purpose, and resolve names through it.

### Added
- **A tunnel can carry all traffic** (`riftroute tunnel add … --all-traffic`,
  or "All traffic, like an ordinary VPN" in the app), except what's routed
  elsewhere on purpose. Profiles, other VPNs' networks, your local network,
  the tunnel's own server and other tunnels keep their path. They're more
  specific than the tunnel's four /2 routes, which take over from the main
  VPN's catch-all (a default or two /1 halves). Exclude routes don't yield
  to it and include rules aren't cut around it, as they would be for a
  tunnel's own networks. IPv6 is blocked while it's connected without an
  IPv6 address. With "block when down", nothing else leaves while it's
  down. Only one tunnel carries all traffic at a time. What mustn't go into
  it (a tunnel's server, the addresses the watchdog probes) is pinned to
  its usual path (docs/tunnels-full.md). While its own server has no path
  outside it (between networks), nothing goes in, and WireGuard never
  follows its server to an address inside the tunnel. One that's connected
  but passes nothing (its server shakes hands but forwards nothing) is
  reconnected after 30 s, waiting longer each time it dies again, so it
  never cuts the machine off. A blip of your own network doesn't count, and
  a login the server now rejects isn't tried again.
- **…and its DNS.** While a tunnel that carries all traffic is connected,
  your system resolves names through it. It uses the DNS servers its
  server gives (OpenVPN's push, WireGuard's `DNS =`, IKEv2's), or ones you
  set for it (`--dns`, or "DNS servers" in the app). Your system's own come
  back when it disconnects, with a panic, and after a crash (at the next
  start). On macOS, riftrouted forwards the system's lookups (a resolver
  of RiftRoute's own for every domain, at a forwarder on loopback) to the
  tunnel's servers, through the tunnel. Beside an NE VPN that captures
  DNS, that's the only way the queries reach the tunnel. Another VPN's
  claim on every domain is set aside meanwhile (up to 5 times in 10
  minutes). On Linux it's set on the tunnel's link through
  systemd-resolved; without it, the system's DNS stays, and the tunnel's
  card says why, as it does when another link also takes every name.
  RiftRoute never rewrites `/etc/resolv.conf`. The DNS servers go into the
  tunnel by routes of their own, and a change that fails is tried again.
  For IKEv2, strongSwan's resolve plugin is loaded only for a tunnel that
  carries all traffic, and only where it can't touch the system's DNS: a
  strongSwan before 5.9.9 beside resolvconf (Debian 12's) would run it, so
  there the server's DNS isn't read, and the card says to set some. The
  macOS strongSwan RiftRoute ships now includes the plugin.

### Changed
- **A route wider than your local network may hold the router.** The
  safety guardrail refused any route containing the router's address. A
  profile listing 192.168.0.0/16 on a 192.168.1.x network was always
  refused, though the network's own route keeps the router reachable. It's
  allowed now when a narrower connected route holds the router, and still
  refused otherwise.
- **A main VPN that takes everything with two /1 halves** (OpenVPN's
  `redirect-gateway def1`) is recognized as the VPN, as one with a default
  route is: include profiles find it.

- **Go 1.26 and Wails 2.13.** Wails 2.13 fixes an origin check
  (GHSA wildcardPatternToRegex); RiftRoute sets no allowed origins, so it
  wasn't exposed.

### Fixed
- `route explain` said "via tunnel X" for a tunnel's server pin, which keeps
  that traffic *out* of the tunnel. It now says "kept out of tunnel X".

## [0.8.0] — 2026-10-04

RiftRoute lives beside Tailscale, and puts back a route another program
removes instead of reading "in sync" while it's gone.

### Added
- **Beside Tailscale.** A Tailscale running on the machine is recognized
  (its interface, what it routes, whether its exit node is on), shown on the
  dashboard, in `status` and `doctor`, and left alone: include profiles —
  their app rules too — no longer take the tailnet into the main VPN,
  exclude profiles and tunnel routes leave its networks and MagicDNS to it,
  and on Linux, with its exit node on, RiftRoute's routes still take effect
  (they're looked up before Tailscale's). A tunnel route inside what
  Tailscale routes is left to it, and the tunnel's card says so. RiftRoute
  never runs or changes Tailscale (docs/tailscale.md).

### Changed
- The app is built with Vite 8 and tested with Vitest 5, and building it
  from source needs Node 22.13 or newer (Node 20 reached its end of life).
  Nothing changes for installed releases.

### Fixed
- **A tunnel connects beside a VPN whose interface has a wide netmask.** A
  tunnel whose server gave it an address in 10.0.0.0/8 was refused next to a
  main VPN run by Apple's IKEv2 client (Windscribe's, for one): that VPN's
  `ipsec0` holds its address with a /8 netmask, so the tunnel's address
  "overlaps 10.0.0.0/8 on ipsec0". macOS routes only that one address to such
  an interface, and nothing clashed. On another VPN's interface, what counts
  now is its address and what the kernel routes into it inside the netmask
  (all of the netmask's network, when that's routed there). A LAN's netmask
  always counts, and so does any netmask when the routes can't be read.
- **An update installs while a wildcard rule keeps learning addresses.** A
  downloaded update waits for 10 minutes without a change before it restarts
  the daemon, and auto-apply's own reconciles counted as changes — a wildcard
  rule learning a busy name's addresses every minute or two, a network
  change. With such a rule the wait never ended: the daemon stayed on the old
  release ("installing at a quiet moment"), "Install now" included. Those
  reconciles no longer restart the 10 minutes; only their ~30 s guard window
  holds an update off. A change you make, and a tunnel you connect or
  disconnect, still do.
- **A route another program removes is put back.** When a VPN client (or
  anything else) deleted a route RiftRoute had installed without changing
  the default route, nothing noticed: drift compared against RiftRoute's own
  records and read "in sync", and the route stayed gone. Drift now checks
  the kernel, so the dashboard, `status` and `doctor` show such routes. With
  auto-apply on, RiftRoute looks every 30 seconds and puts them back through
  the usual guarded apply. With it off, `riftroute apply` does. A route
  removed again and again (three times in 10 minutes) isn't fought over: it
  is left out for 30 minutes and `doctor` says another program keeps
  removing it. A tunnel's routes are never left out (block mode's
  refusals above all): they're put back every time, as before. And where
  another program now routes the same destination itself, RiftRoute leaves
  that route alone — it never replaces a route it didn't make — says so,
  and puts its own back once the other is gone. Reported, with a first fix,
  by [@lzcook](https://github.com/lzcook) (#7).
- **The physical gateway is the one macOS uses.** With Wi-Fi and Ethernet
  both up and no VPN winning, exclude routes went through the first
  interface by name, not the one macOS made primary. The winning default's
  next hop now counts first when it's physical. (#7)
- **A new router behind the VPN is noticed.** With a VPN's default winning,
  a change of the physical gateway — a new Wi-Fi network with the same
  addressing, Ethernet plugged in — fired no network event, and exclude
  routes kept the old next hop until something else changed. The network
  watcher now follows the physical defaults too. (#7)

## [0.7.0] — 2026-10-02

Anonymous telemetry, with the exact report always one click away, and a
dashboard that shows a bad release before most installs take it. IKEv2
tunnels log in with a username and password or a shared secret, and a
tunnel route keeps out what it mustn't carry and routes the rest.

### Added
- **An anonymous daily report** (docs/telemetry.md). Counts and versions
  only: version, OS and architecture; starts, unclean starts and update
  outcomes; at `full` (the default), what's configured (how many profiles,
  rules of each kind, tunnels of each type) and how changes and tunnel
  connections went, by fixed error codes. Never an address, a network, a
  domain, a name, or anything you typed — at any level, hashed or not; the
  report holds only numbers and values from fixed lists, and both ends
  refuse anything else. The install id is random and renewed every 30
  days. `basic` sends the first half only; `off` makes no request at all
  and keeps no counts.
- **You're told before anything is sent.** The app shows a one-time notice
  with *See what's sent* and a one-click *Turn off*; the CLI tells you on
  the first `riftroute status` or `doctor` on a terminal. No report goes
  until then (or a week after the first start, where nobody can be told).
- **The exact report.** `riftroute telemetry show`, the notice, and
  Settings → Telemetry show the report as it would be sent now, the last
  one sent, and when the next goes (`GET /telemetry` on the daemon).
- **Monitoring on the update server.** Reports are taken strictly (8 KiB,
  schema-checked, one per install per day, throttled, no address
  recorded), kept 180 days, and capped so a flood can't fill the server's
  disk (5,000 a day; none past 512 MiB of reports or under 1 GiB free). The admin dashboard shows, for 7, 30 or 90
  days, installs per day, each version's unclean starts, updates and
  rollbacks, failed and slow changes and tunnel failures; tunnel sessions
  per protocol with failure causes; why changes were refused or rolled
  back; platforms and feature use — and flags a version doing clearly worse
  than the one before it. The same numbers are a JSON summary behind a
  read-only token (`riftroute-server telemetry-token`).

- **IKEv2 profiles that log in with a username and password (EAP) or a
  shared secret connect.** The username and password are the profile's, or
  yours when it leaves the password for the device to ask: `riftroute
  tunnel add` asks for it (or reads it with `--password-stdin`), and so
  does the app. A shared secret needs strongSwan 6.1 or later: RiftRoute's
  own on macOS; on Linux an older one is refused, saying why. Secrets go to
  strongSwan on its input, never in its command line. A username and
  password the server rejects stop the tunnel instead of retrying, so they
  can't lock the account — unless they had connected: then the server's
  login backend is likely failing for a moment, and they're tried again
  after 5, 15 and 30 minutes before the tunnel gives up.

- **A tunnel route that holds your router, a DNS server or another
  protected address goes in, minus that part.** Before, `10.0.0.0/8` was
  refused whole on a network whose DNS server is `10.255.255.1`, and
  `192.168.0.0/16` on a `192.168.1.x` Wi-Fi. Now what mustn't go into the
  tunnel — the router's network, a DNS server in use, an address RiftRoute
  probes to check changes, a tunnel's server — is kept out, and the rest
  goes in; routes other VPNs or the system have inside it keep theirs. The
  tunnel's card, `riftroute tunnel list`, `doctor` and saving the tunnel say
  what was kept out and why, on this network. The same holds for a tunnel
  set to block while it's down. Only the first 8 DNS servers of each
  family count, and a tunnel set to block never leaves a route out in the
  clear because of them.

### Changed
- `riftroute update mode` no longer says automatic install is still to
  come: it's been here since 0.2.6.
- Built with Go 1.25.14, which `go.mod` now pins, so local and
  `go install` builds get its security fixes too (releases already had
  them). The `wails dev` web framework and the frontend's test tools are
  updated past their security advisories; none of them is in what ships.
- On Debian and Ubuntu, IKEv2's install help adds
  `libcharon-extauth-plugins` (username-and-password logins need it).

### Fixed
- **An IKEv2 tunnel follows a new address.** When strongSwan connects
  again after a network change and the server hands out another address,
  the tunnel's address and routes move with it; it stayed on the old one.

## [0.6.1] — 2026-10-01

IKEv2 tunnels connect to servers that don't ask for the client's certificate.

### Fixed
- **IKEv2 tunnels connect to servers that don't ask for the client's
  certificate.** charon-cmd sent it only when asked, so against such a
  server (which waits for it, as Apple's client always sends it) the login
  went unanswered and the tunnel stayed "connecting". The charon-cmd
  RiftRoute ships on macOS now always sends it (a second small patch,
  `packaging/strongswan/charon-cmd-send-cert-always.patch`); the Docker test
  covers such a server. Linux's distribution charon-cmd still sends it only
  when asked.

## [0.6.0] — 2026-10-01

IKEv2 tunnels from configuration profiles, and every change shown as it's made.

### Added
- **IKEv2 tunnels from a configuration profile.** Import a `.mobileconfig`
  (signed or not) — the file an iPhone or Mac installs for an IKEv2 VPN — on
  the Tunnels page or with `riftroute tunnel add <name> <profile.mobileconfig>`.
  It carries the server, the identities, the encryption settings and the
  login certificate; only the networks you list go through the tunnel (the
  profile's full tunnel, DNS and on-demand rules are left out), with
  everything other tunnels have: server pins, routes only while connected,
  profiles through it, when-down. The card shows when the certificate
  expires, and warns two weeks ahead. Profiles that log in with a
  certificate connect; username/password (EAP) and shared-secret ones are
  saved but refused at connect for now.
- They run on strongSwan's `charon-cmd`, one per tunnel, followed over its
  control socket: a dropped connection is noticed and reconnected, a failed
  one explained (a rejected certificate, unmatched encryption settings, a
  server identity mismatch, an unreachable server, a missing plugin). On
  macOS RiftRoute ships its own (strongSwan 6.1, built from pinned source
  with one patch so charon never adds routes), installed beside the daemon
  and kept current — and put back by an update check — like openvpn; on
  Linux it uses the distribution's, and says what to install.
- `make test-ikev2-linux`: a real IKEv2 connection in Docker against a
  strongSwan server with a full tunnel, with the distribution's strongSwan
  and with the one RiftRoute ships (`SWAN=6`); in CI too.
- **You can see a change being made.** While the app makes a change — a
  profile turned on and applied, a route added, a config imported — it
  shows each step as it happens: waiting for another change to finish,
  looking up the profiles' domain addresses (counted), checking the change
  is safe, changing routes (counted). A quick change shows nothing; a slow
  one is visibly working instead of looking stuck.
- **History says how long a change took**, and where a slow one spent the
  time, and **why a change was rolled back**: the connection was lost, it
  wasn't kept in time, it was reverted on request, or the daemon stopped.
  The daemon's log notes any change that took over 2 seconds.

### Changed
- **A change no longer waits on DNS for names it has looked up before.** A
  profile's domain answers now last as long as the 5-minute re-resolve that
  refreshes them. They used to expire after 60 seconds, so most changes
  looked every name up again, one after another, while every other change
  waited. Names are also looked up together now, and a name that fails is
  retried after 2 minutes, not on every change. So a change can use an
  answer up to about 5 minutes old; the re-resolve still follows a CDN that
  moves.

### Fixed
- **The app no longer reports a slow change as failed.** It gave up after
  10 seconds even though the daemon went on to make the change. A change
  now has 2 minutes, with its progress shown.

## [0.5.0] — 2026-09-28

Tunnels: profiles through a tunnel, and what happens while one is down.

### Added
- **Profiles through a tunnel.** A profile has a third target next to
  Exclude and Include: **Through a tunnel**. Everything it holds — CIDRs,
  IPs, domains with wildcards, lists — goes into one of your tunnels
  (OpenVPN or WireGuard) while it's connected, and takes its usual path
  while it isn't. The tunnel's card lists the profiles sent into it, each
  with its on/off toggle, and the lookup says "via tunnel <name>". In a
  config file: `mode: tunnel` and `tunnel: <name>`.
- **When a tunnel is down: use the usual path, or block.** Each tunnel has a
  "When it's down" setting. **Use the usual path** (the default) lets its
  networks go the way they would without it. **Block its networks** refuses
  them while the tunnel should be up but isn't — connecting, reconnecting,
  or failed — so nothing meant for it leaves another way; apps get "no
  route to host" at once. It covers the profiles routed through it too.
  Disconnecting it (**Stop blocking** on a failed one) lifts the block, and
  so does the panic button; a restart into an update keeps it. Up without
  IPv6, a blocking tunnel refuses its v6 destinations rather than let them
  out. The lookup says "blocked · tunnel <name> is down". On the command
  line: `riftroute tunnel add|edit … --when-down block|fallback`.

### Changed
- **A reconnecting tunnel carries nothing.** Its networks used to stay on
  its interface while it reconnected — into a tunnel that was down, which in
  effect blocked them. Now, by default, they take the usual path during
  every reconnect (an OpenVPN ping-restart, a WireGuard stall) until it's
  back; set the tunnel to block to keep them from leaving another way.
- **The route lookup names the tunnel** traffic goes into — "via tunnel
  con3 · WireGuard", in the app and `riftroute route explain` — rather than
  "via VPN" with a `tunnel:` profile tag. The routing table shows a tunnel's
  routes as the tunnel's.

## [0.4.0] — 2026-09-27

Tunnels: WireGuard, next to OpenVPN.

### Added
- **WireGuard tunnels.** A WireGuard configuration — the standard `wg-quick`
  file providers hand out — runs as a split tunnel next to your main VPN, like
  an OpenVPN profile: `riftroute tunnel add <name> <file.conf> --route <cidr>…`,
  or the Tunnels page, which takes a `.conf` as well as an `.ovpn`. It's built
  in (wireguard-go, inside the daemon): nothing to install on macOS or Linux,
  and a WireGuard tunnel connects even while openvpn is missing. Its
  `AllowedIPs` never become routes and its `DNS` and scripts are ignored, so
  only the networks you list go through it. The state follows its handshakes
  (connected, reconnecting after 3 minutes without one, failed when the first
  doesn't come), and an endpoint given by name is followed when it moves.

### Fixed
- **Release binaries built beside the app aren't stamped `-dirty`.** The CLI
  and daemon inside the 0.3.0 DMG reported `4b61541-dirty`: `go.mod` wasn't
  tidy, and the app build tidied it. CI now checks it.

## [0.3.0] — 2026-09-27

Tunnels: an OpenVPN split tunnel next to your main VPN (thanks @ssenerg for
the first version).

### Added
- **Tunnels: run an OpenVPN connection next to your main VPN.** Connecting a
  second VPN client used to knock the first one off (Windscribe dropped when
  OpenVPN Connect came up): the OpenVPN server pushes `redirect-gateway` and its
  own DNS, which take over everything. RiftRoute can now run the OpenVPN
  profile itself as a split tunnel — `riftroute tunnel add <name> <profile.ovpn>
  --route <cidr>…`, or the new **Tunnels** page. Only the networks you list go
  through it; the server's redirect-gateway, pushed routes, and pushed DNS are
  ignored, so the main VPN keeps the default route. The tunnel's routes go
  through the guarded Apply Protocol (visible as `tunnel:<name>` in the routing
  table and route-explain) and are removed on disconnect, panic, and shutdown.
  By default the OpenVPN server is reached around the main VPN, like OpenVPN
  Connect does (`--via default` to go through it). The profile is checked
  against an allowlist before the root daemon runs it, and the profile and
  password are kept in a root-only directory, never in the database or API
  responses.
  `riftroute tunnel log <name>` shows openvpn's own output, and a connection
  that can't reach its server says why (e.g. another VPN's firewall). While a
  tunnel is up, its networks win over exclude profiles, so a wildcard domain
  that resolves an internal host to a private address can't pull it back out.
  Include rules are cut around a live tunnel's networks too, and what gave
  way to a tunnel — an exclude route inside its networks, the part of an
  include rule it took — comes back when it disconnects, with auto-apply off
  too; a profile deleted or disabled meanwhile stays out.
  Profiles made for OpenVPN Connect work against older servers too: the
  profile's `cipher` (e.g. AES-256-CBC) is still offered to the server, which
  openvpn 2.6+ otherwise stops doing, so the server hung up after the login.
  Files a profile names are read only from its own folder (a login file only
  from right beside it). The addressing a server hands the tunnel is checked
  too: a network wider than its own, one that overlaps your networks, or a
  peer at your router, DNS server or connectivity check is refused. Tunnels
  you connected come back after an automatic update restarts the daemon.
  Works on macOS and Linux.
- **openvpn comes with RiftRoute on macOS.** A static OpenVPN 2.6 build ships
  in the app, the release tarballs and the Homebrew formula, and installing
  the daemon puts it root-owned beside it — never Homebrew's openvpn, which
  the user who installed Homebrew could swap for something the daemon would
  run as root. On Linux tunnels use the distribution's (2.5 or newer; the
  `.deb` recommends it): until it's there, the Tunnels page and `riftroute
  tunnel list` say so up front, with the install command for your system
  (apt, dnf, pacman, zypper, apk, …), and pick it up without a restart. Only
  a root-owned openvpn in a root-owned folder is ever run.
- **Updates keep openvpn in step (macOS).** An update installs its release's
  openvpn together with the daemon and checks it the same way (signed hash, a
  self-test); rolling the update back puts the previous openvpn back — or
  keeps the one the update added, which every daemon can use.
- **A missing openvpn is put back (macOS).** A daemon updated by 0.2.6's
  updater, which knew only the daemon, has no openvpn: the next update check
  installs the one the newest signed release ships (never a halted one) —
  also while the daemon itself is held back from that release, and on
  **Check for updates**, which the Tunnels page offers, even with updates
  off.

### Changed
- **The daemon gets 40 s to stop on macOS** (launchd's ExitTimeOut, up from
  its default 20 s, for daemons installed from this version on): on shutdown
  it takes every tunnel down and settles pending route changes first, instead
  of being killed halfway.

### Fixed
- **Only one daemon runs per install.** The daemon locks its state before
  doing anything; a second copy (say, a manual run beside the service) stops
  with a clear message instead of touching the running daemon's routes and
  tunnels.
- **Updates: a release built for another architecture is skipped** on macOS
  instead of being downloaded again at every check.
- **Dialogs work with the keyboard and screen readers:** Escape closes them,
  Tab stays inside, focus returns to where it was, and each is announced by
  its title.

## [0.2.8] — 2026-09-26

### Added
- **The desktop app updates itself too.** It follows the daemon: once the
  daemon runs a newer release, the app installs that same release — on its own
  (updates: auto) or when you click *Update the app* in Settings → Updates
  (notify) — and asks you to restart it; nothing is closed for you. It checks
  the release's signature itself, installs only the app the release signed,
  and keeps the previous one. On macOS it updates the app where you installed
  it; on Linux, an AppImage. This is the last version whose app you install by
  hand.

### Fixed
- `riftroute update` says "checked 5 minutes ago" instead of "checked 5m0s ago".
- The app bundle says which version it is (Finder's Get Info showed 1.0.0).

## [0.2.7] — 2026-09-26

### Fixed
- **A route whose gateway changes is no longer lost.** When the network
  changed (Wi-Fi → Ethernet, a new router) or the VPN's gateway did, an
  exclude route — or Linux include mode's tunnel default — could disappear
  while RiftRoute still showed everything in sync. It is now replaced in
  place, and rolled back the same way.
- **View → Explain (⌘3)** opens the route lookup on the Routing Table instead
  of a blank page.
- Tinted colors render: error and warning boxes, badges and the sidebar's
  selected item had lost their tint (thanks @ssenerg).
- Release builds no longer call themselves "-dirty".

## [0.2.6] — 2026-09-26

Automatic, signed updates. From this version on, the daemon keeps itself up to
date — and can't be handed anything the maintainer didn't sign.

### Added
- **Signed automatic updates of the daemon.** Every release is described by a
  manifest signed with a key that lives only on the maintainer's machine; the
  daemon trusts nothing but that signature and checks every download against
  the signed SHA-256 and size. Before switching it tests the new version on a
  copy of its database (with the service's own arguments), installs only when
  nothing is being applied or awaiting confirmation, and rolls back on its own
  — no network needed — if the new version doesn't come up healthy; a version
  that was rolled back is never offered again. Updates come from
  riftroute.tellnew.tech, with GitHub Releases as the fallback; the maintainer
  can roll a release out gradually or halt it. Update checks send nothing that
  identifies your install.
- **Choose how:** Settings → Updates (or `riftroute update mode`): install
  automatically (default), notify me, or off. `riftroute update`, `update
  check`, `update install`, `update rollback`; the app shows what the updater
  is doing, with Check now, Install and Go back to the previous version.
- Only the daemon installed as a service updates itself; `.deb` installs are
  updated through the package manager, and the desktop app tells you when a
  new version is out.
- For maintainers: `riftroute-release` (keygen, sign, publish) and
  `scripts/publish-manifest.sh`. See docs/updates.md.

**This version itself is installed the usual way** (it's the first with the
updater); later versions arrive on their own.

## [0.2.5] — 2026-09-24

Fixes the app getting stuck "offline" after you stop and start the daemon, and
the macOS window's buttons covering the sidebar. Both from
[@ssenerg](https://github.com/ssenerg) — thank you.

### Fixed
- **Start after Stop brings the daemon back (macOS).** After stopping the
  daemon from the app, Start never reconnected: the app had fixed the socket
  path while the daemon was down and kept using the dead one, and Start on a
  still-loaded job reloaded it — killing the fresh daemon and tripping
  launchd's 10-second respawn throttle. The app and the menu-bar tray now
  re-resolve the daemon's socket for every connection; Start only kickstarts a
  loaded job; Start and Restart wait (up to 15 s) until the daemon actually
  accepts connections, and show its log if it doesn't. (#13)
- **Window chrome on macOS.** The close/minimize/zoom buttons sat on top of the
  sidebar's logo, and the window couldn't be dragged by its top. The sidebar
  now reserves the title-bar band on macOS, and the sidebar top and the page
  header drag the window (buttons inside them still work). Windows and Linux
  are unchanged. (#14)

## [0.2.4] — 2026-09-23

Fixes VPNs failing to connect while exclude profiles are on, makes the kill
switch real — and unable to lock a VPN out — and lays the groundwork for safe
automatic updates, telemetry you control, and private bug reports.

### Fixed
- **VPN + exclude profiles.** With a point-to-point VPN whose default route has
  no gateway address (e.g. Windscribe over IKEv2, `ipsec0`), RiftRoute couldn't
  find the physical gateway ("no physical gateway for v4"): exclude profiles
  stopped applying and auto-apply was refused by a safety guardrail. The
  physical default is now read straight from the routing table. Verified on
  the reporting machine.
- **Kill switch: actually enforced on macOS, and it never cuts your VPN.** Its
  rules used to go into a pf anchor nothing referenced, so it said "on" and
  enforced nothing; and its allow-list (tunnels up at the time, gateway, LAN)
  blocked a VPN's handshake to its server so it could never reconnect. It is
  now one rule on the physical interfaces: *your apps* can't leave outside a
  tunnel except to the LAN or destinations your exclude profiles route around
  the VPN; tunnels are never guarded and root/system accounts never blocked. It
  passes nothing another firewall blocked and keeps no connection state.
  **Safe mode:** some VPN apps send their own connection from your user account
  (Windscribe in WireGuard mode does — found on a real Mac), which the rule
  would cut. RiftRoute watches its own counters and, when it blocks anything
  while a tunnel is up, refuses to turn on or turns itself off and says why —
  use that VPN app's own kill switch then. Your choice survives restarts and
  reboots; Panic and `daemon uninstall` remove it. Verified live on real pf,
  including `pf.conf` restored byte-identical.
- **Install/restart races.** launchd `bootout` was followed immediately by
  `bootstrap`, which could fail or leave the old daemon running; install now
  waits for the old job to unload. Linux reinstalls restart the service instead
  of leaving the old binary running. `daemon status` no longer reports a running
  daemon as "not loaded" to non-root users.

### Added
- **Which build is running.** The daemon reports its commit, build date, binary
  and start time; CLI and app warn when a newer build is installed but not yet
  running, or when app and daemon are out of step.
- **Downgrade protection.** `daemon install` refuses to replace a newer daemon
  with an older one (`--allow-downgrade` to override) and verifies afterwards
  that the installed build is the one running.
- **Update and telemetry preferences** (Settings, `riftroute update mode`,
  `riftroute telemetry`, YAML `settings.updates` / `settings.telemetry`). This
  version neither auto-updates nor sends telemetry; your choice is kept for when
  it does.
- **Private bug reports.** `riftroute bugreport` and Diagnostics → Bug report
  build a report with addresses, domains, names, home paths and your time zone
  replaced by placeholders; nothing is uploaded. Replaces "Copy JSON", which put
  unredacted state on the clipboard.
- `scripts/diagnose-vpn-conflict.sh` (read-only VPN-conflict diagnostics) and
  `scripts/live-killswitch-test.sh` (root test of the kill switch on real pf).

### Changed
- Database migrations are versioned and expand-only, so a previous release can
  run on a migrated database (the basis for update rollback); the crash journal
  and snapshots carry a format version, and entries a build can't read are kept
  and reported instead of silently skipped.
- Local builds are labelled from `git describe` instead of `0.0.1-dev`.

## [0.2.3] — 2026-07-08

Makes wildcard domain rules cover subdomains reliably, and sets honest
expectations about what that coverage is.

### Added
- **Proactive wildcard pre-warming.** Wildcard learning was purely reactive — a
  subdomain only got a route once an app resolved it *through* RiftRoute's
  scoped resolver, so distinct-IP subdomains raced the first connection, and
  anything resolved over browser DNS-over-HTTPS or from cache never routed at
  all. The daemon now resolves each wildcard's apex plus a built-in list of
  common subdomains (`app`, `api`, `www`, `admin`, `cdn`, `stream`, `market`,
  …) **itself**, straight to the upstream resolvers, so their routes exist
  before anything connects — independent of the browser. Reactive learning
  still catches anything outside the list. Runs on rule-add and refreshes on the
  maintenance tick. Verified against a real wildcard domain: adding the rule
  with no browser involved pre-routes the common subdomains to the distinct IPs
  the site actually uses.

### Changed
- **Honest wildcard messaging.** The Profile Builder hint, the Diagnostics
  "Wildcard DNS learner" check, and a new README "Domain rules & wildcards"
  section now explain that common subdomains are pre-warmed and others are
  learned as apps use them, that rare/custom subdomains outside the list (or
  resolved via DoH/cache) aren't guaranteed, and that a specific important
  subdomain can be added as its own exact `domain` rule for certain coverage.

## [0.2.2] — 2026-07-08

Follow-up round hardening the routing table, wildcard domains, and toggles from
hands-on testing.

### Added
- **Full edit/delete of external routes** (added via terminal, DHCP, a VPN
  client — anything RiftRoute doesn't own): the Routing Table gains per-row
  Edit and Delete, run through a new plan-level Apply Protocol path
  (`ApplyPlan`) with the same WAL journal, connectivity watchdog, and
  commit-confirm countdown as a profile apply — but **without** ownership
  records, so a user's edit of system state is never re-touched by panic or
  crash recovery. The default route is protected (delete refused; edit allowed),
  and the guard catches a non-canonical `128.0.0.0/0` the kernel would mask to
  the real default. Managed routes are refused with a pointer to their profile.
- **Wildcard subdomains route end-to-end** (`*.example.com`): a loopback DNS
  learner, pointed at by per-domain resolver files (macOS) or systemd-resolved
  (`resolvectl`, Linux), relays lookups verbatim while learning the real
  subdomain addresses apps resolve — which then route automatically. Learned
  answers carry a TTL, are recency-capped, persist across restarts, and drive a
  debounced reconcile. A new `wildcard-dns` doctor check reports learner health.

### Fixed
- **Toggle switches** rendered with the knob outside the track (WebKit derived
  an unanchored absolute child's position from the button's centered text) —
  anchored with `left-0`; ON/OFF now read clearly in both light and dark mode.
- **Route-op guardrail**: default-route detection is by prefix length after
  parsing, and destinations are canonicalized to their masked form, so no
  non-canonical prefix can bypass the keep-default guard; the managed-route
  check matches by destination+table+family (the kernel's delete granularity).
- **DNS learner robustness**: in-flight handlers drain on stop and are
  concurrency-bounded; persistence is coalesced behind a 60s maintenance tick
  (no DB thrash under a lookup flood) that also GCs expired addresses and keeps
  upstreams current as resolvers change; resolver files are installed only when
  the proxy has an upstream, so a scoped resolver can never blackhole a domain.
- **Split-DNS precedence**: an explicit user resolver for a domain always wins
  over a wildcard learner entry for the same domain; the non-atomic resolver
  rewrite is serialized.
- Per-app builder copy clarifies macOS matches by the user a process runs as
  (PF socket owner); the edit-route gateway field rejects the profile-only
  `auto` value.

## [0.2.1] — 2026-07-07

A comprehensive UX and functionality overhaul across every screen.

### Added
- **Routing Table overhaul**: free-text filtering with owner chips; a "Where
  does traffic go?" lookup answering which gateway/route an IP *or domain*
  takes (kernel + simulated decision, matched row highlighted); routes sorted
  by real kernel lookup precedence (most-specific first, then metric); a
  policy-rules card showing how include-mode/per-app traffic is steered; and
  **manual routes** — add/delete single destinations (via VPN or bypass)
  backed by well-known profiles so they ride the full Apply Protocol
  (validation → guardrails → WAL → commit-confirm) and survive restarts.
- **Searchable pickers for per-app rules**: new `/system/users` and
  `/system/apps` catalogs (macOS Directory Services users; Linux cgroup-v2
  units) feed a keyboard-navigable Combobox in the Profile Builder — no more
  free-text-only uid entry (free text remains valid).
- **Snapshot restore**: snapshots now capture the pre-change profile set and
  `POST /snapshots/{id}/restore` puts the policy back exactly (including
  removing later profiles), reconciling through the protocol with
  commit-confirm. Retention keeps the newest 50. The History panel refreshes
  live and offers Restore per snapshot.
- **Flows filters**: free-text (process/pid/address/state), protocol chips,
  and interface chips derived from live data; process PIDs now captured from
  `ss`/`lsof` and displayed.
- **Diagnostics troubleshooting card**: kill switch, panic flush, daemon
  restart, and copy-report-as-JSON in one place; checks carry plain-language
  names and explanations, with report freshness shown and 10s auto-refresh.

### Fixed
- **Managed count / drift on macOS**: the dashboard derived "managed" from
  kernel owner tags that only exist on Linux — macOS showed 0 managed routes
  and permanent drift, and the doctor false-warned. The core service now reads
  the same ownership map the apply protocol uses; state additionally reports
  `managed_rule_count` so PF/per-app-only policies don't read as "0 managed".
- **Wildcard domains**: `*.example.com` passed validation but resolved as a
  literal DNS query, silently installing nothing. Wildcards now resolve their
  apex consistently across the resolver, the re-resolver, and split-DNS.
- **Domain rules on v4-only networks**: AAAA answers no longer make a whole
  exclude-mode profile unappliable — the family without a physical path
  degrades fail-safe (destinations stay tunneled) as long as the other family
  applies; no path at all is still an error so drift shows attention.
- **Linux visibility gaps**: `ip route` listing now includes the Model B
  table (5252) — include-mode routes were invisible to the table view, the
  ownership tag-scan, and crash repair. The per-app cgroup→fwmark nft marker
  is now actually wired (it previously had no callers), synced with enabled
  include-profiles on startup and every profile change.
- **Profile Builder**: the dry-run Review now renders the +adds/−removes diff
  (previously fetched and discarded), clears when the form changes, and
  scrolls into view; partial success ("saved but reconcile failed", e.g.
  include mode with the VPN down) is reported as `apply_error` with the save
  acknowledged instead of a bare failure; per-app rules in exclude mode are
  rejected with a clear message instead of silently ignored; the decorative
  never-persisted strategy dropdown was removed; the priority field can be
  blanked while retyping.
- **Toggles**: the dark-mode knob was surface-on-surface (invisible). New
  knob/track tokens contrast in both themes, plus a focus ring, disabled
  state, and a danger tone; the kill switch is the same Toggle everywhere.
- The standalone Explain page merged into the Routing Table; deep views
  (rules, snapshots, audit) refresh on live state events.

## [0.2.0] — 2026-07-06

The complete M0–M7 product, now with full macOS routing parity and a GUI that
covers the entire configuration surface. Supersedes v0.1.0 (which shipped a
subset of this list); everything below is part of this release.

### Security
- Dev-toolchain dependency upgrades resolving all open Dependabot advisories
  (5: 1 critical, 1 high, 3 moderate — none shipped in release binaries):
  vitest 2.x → 3.2.7 (critical: UI-server arbitrary file read/execute),
  vite 5.x → 6.4.3 (`server.fs.deny` bypass, dep-map path traversal,
  launch-editor NTLM hash disclosure), esbuild → 0.25.12 (dev-server CORS).
  `npm audit`: 0 vulnerabilities.

### Added

**Core & safety**
- Privileged daemon (`riftrouted`) owning all route mutation; unprivileged CLI
  (`riftroute`) and Wails desktop app (`RiftRoute.app`) over a peer-cred-gated
  Unix domain socket (HTTP/JSON + SSE).
- Apply Protocol: snapshot → reconcile → dry-run → watchdog → atomic apply with
  precomputed inverse → verify → commit-confirm → rollback. The §2.5 failure &
  recovery matrix is green on the fake provider and the Linux netns suite.
- Ownership-scoped mutation (`proto riftroute` on Linux; ownership DB on macOS).
- Crash recovery via ownership reconcile on startup.

**Routing**
- Exclude mode (Model A: host/CIDR routes) and include mode — Linux **Model B**
  (dedicated table `5252` + `ip rule … proto riftroute`) or macOS **PF
  `route-to`** anchors (the Darwin analogue), bringing policy-routing and per-app
  parity to macOS. The abstract policy rule flows through the same plan / inverse /
  write-ahead journal / reconcile machinery; the provider renders it into its
  native primitive.
- Rule types: `cidr`, `ip`, `domain` (scheduled re-resolution), `asn`/`country`
  (with a MaxMind MMDB), and `app` — Linux cgroup + fwmark, or macOS PF matching
  the socket owner (uid/username).
- Safe CIDR aggregation, conflict/overlap detection, and an LPM route-explain
  simulator with drift detection.
- Subscribable lists (HTTPS-only, size-capped, checksummed, never executed).

**Auto-apply & monitoring**
- Network-change monitor + debounced reconciler (auto-apply on VPN up/down etc.,
  guardrails kept), and a background domain re-resolver.

**Power features & observability**
- Kill switch (nftables on Linux / pf on macOS) with a reconnect allow-list.
- Doctor diagnostics battery + IPv6/DNS leak detector + MTU/blackhole check.
- Live flow monitor (per-connection via-VPN vs direct correlation).
- Per-domain split-DNS (macOS scoped resolvers / Linux resolvectl).
- `riftroute watch` live TUI; menu-bar/tray companion with quick toggles + Panic.
- Safe update check against GitHub Releases (SHA-256 verified; never self-replaces).

**Desktop GUI**
- Dashboard, Routing Table, Route Explain, Profiles (staged changes +
  commit-confirm countdown), History (audit timeline + snapshots), Diagnostics,
  and a Settings screen (theme, behavior, daemon & capabilities).
- **Interactive Profile Builder** on the Profiles screen — a fully visual
  create/edit designer: name + description + enabled toggle, an Include/Exclude
  mode selector, and dynamic add/remove managers for CIDR/IP targets, domain rules,
  and per-app rules (a strategy dropdown: by uid/username on macOS, by application
  on Linux). Every field validates inline as you type (a bad IP like `999.999.999`
  shows an error next to the input, never freezing the window); a live banner shows
  the staged changeset (`+N routes · +M domains · +K app rules`); **Preview**
  dry-runs the real plan; **Apply Changes Safely** serializes to the backend model,
  re-validates over IPC, journals (WAL), and commits atomically with commit-confirm.
  Profiles can also be deleted (guarded). Backed by a single-profile save/delete API
  (`POST`/`DELETE /profiles`) that shares the config file's strict validation but
  touches only that one profile (lists and split-DNS untouched).
- **Import / Apply Config File** on the Profiles screen — a native file picker
  brings `riftroute apply file.yaml` into the window: pick a `.yaml`/`.yml`, get
  daemon-side strict validation with line-referenced errors, a visual `+X / −Y`
  preview, and an atomic commit-confirmed apply. No terminal required; corrupt or
  invalid files render inline instead of crashing the UI.
- **Visual lists manager** on the Profiles screen — create/edit/delete reusable
  rule lists without YAML: static CIDR/IP entries with inline validation, or a
  remote (subscribable) https source with a refresh interval and a "Refresh now"
  action. Deleting a list a profile still references is refused with a friendly
  message. The Profile Builder attaches lists as toggleable references. Backed by
  `POST`/`DELETE /lists`.
- **Split-DNS editor** in Settings — per-domain resolver routes are now edited
  visually, persisted (they survive daemon restarts; startup re-applies them),
  and applied live (`GET`/`PUT /splitdns`). The declarative `/config` path
  persists the same selection, so file and UI stay in sync.
- **Live Flows view** — the flow monitor joins the GUI: every active connection
  with its process, remote, interface, and a via-VPN/direct verdict,
  auto-refreshing, with an all/VPN/direct filter.
- **Export config** in Settings — everything assembled visually (profiles, lists,
  split-DNS) serializes back to the same git-committable `riftroute.yaml` via the
  native save dialog; the export round-trips through the importer.
- **Update check** in Settings — queries GitHub Releases and shows the newer
  version + download URL; nothing is ever self-installed.
- **Auto-apply is now a live toggle** in Settings (was display-only): it flips
  reconcile-on-network-change at runtime — no daemon restart — and the choice is
  persisted, so it survives restarts. The reconcile loops always run and gate
  each pass on the toggle; the connectivity guard still protects every apply.
- The Capabilities card credits each platform's native backend (`pf` on macOS,
  `nftables` on Linux) and no longer shows macOS as merely "missing" the Linux-only
  fwmark / proto-tag primitives.
- In-app daemon setup — no terminal required: a first-run "Set up RiftRoute"
  screen installs + starts the privileged service via the native admin prompt,
  and Settings → Daemon service offers start / stop / restart / uninstall. The
  daemon is installed with `-allow-uid <desktop user>` so the unprivileged GUI
  can control a root daemon (socket handed to that user; writes still peer-cred
  gated). The CLI + daemon are bundled inside the app.

**Tooling & release**
- Cross-compiled CLI/daemon tarballs + checksums; `.deb`, `.dmg`, AppImage, and
  Homebrew packaging; tag-driven release workflow (code signing/notarization
  gated on Apple secrets).
- The macOS `.dmg` is now a **universal** build — the GUI (`wails -platform
  darwin/universal`) and the bundled CLI + daemon (`lipo` of arm64 + x86_64) run
  on every Mac, Apple Silicon and Intel.
- CI: Go race tests, real end-to-end suite, Linux netns suite, cgo-free cross
  builds, native GUI builds, and frontend smoke tests.

### Security & host-safety (pre-ship audit)
- **Crash-safe apply.** A write-ahead journal records how to undo a transaction
  *before* the kernel is touched; on startup, any in-flight/on-probation tx is
  reverted (fail-safe) — the only recovery that works on macOS, where kernel
  routes carry no owner tag. Closes SIGKILL/power-loss orphan routes and the
  "killed while the watchdog was armed" gap. (netns-tested on a real kernel.)
- **LPE fix.** The root daemon binary now installs to `/Library/PrivilegedHelper
  Tools` (root-only), not `/usr/local/bin` (admin-writable on macOS → root code
  swap). Binary/plist/unit are chowned to root and rejected if symlinked; the log
  dir is hardened.
- **Uninstall restores the host.** Uninstall now flushes all managed routes/rules
  (while the daemon is live — its DB is authoritative on macOS) before removing
  the service and binary, instead of leaving them installed.
- **No crash strands the user.** Every long-lived daemon goroutine (poller,
  reconciler, watchdog, tx-resolver) recovers from panics; an apply/resolve panic
  forces a rollback rather than freezing a half-applied change with a dead
  watchdog.
- **Fail-safe on unreadable gateway.** A transient gateway read (DHCP renewal,
  Wi-Fi↔Ethernet) no longer silently disables the gateway-capture guardrail or
  fires spurious reconciles; main-table changes are refused until the gateway is
  verifiable.
- **Conflicting routes refused** before apply; rollback reports its true outcome
  (keeps ownership + journal on an incomplete revert instead of a false success).

### Fixed
- **macOS daemon install now actually starts** (was "installed but never ran"):
  switched the launchd verbs from the legacy `launchctl load` to `bootstrap
  system` / `bootout` / `kickstart` (validated on macOS 15); the escalated install
  strips download-quarantine from the bundled CLIs first so Gatekeeper can't block
  them; the GUI reconnects to the system socket after install; and install now
  waits for the socket and surfaces the daemon log on failure instead of failing
  silently.
- macOS `.dmg` no longer reported "damaged": the app is re-signed (ad-hoc when no
  Developer ID) after the CLIs are bundled, so the signature stays valid.
- New minimal app icon (a clean split-route fork on an indigo tile).
- GUI Panic and kill-switch confirmations were no-ops because `window.confirm()`
  is unimplemented in the Wails WKWebView; replaced with an in-app confirm modal.
- GUI degraded/real-provider `null` slices (`interfaces`/`defaults`/`servers`/
  `addrs`) no longer crash the dashboard (null-guards + error boundary).
- GUI showed a blank window with the real provider: macOS interfaces with no
  address marshal `addrs: null` and the dashboard dereferenced `addrs[0]`. Added
  null guards + an error boundary so one bad field can't blank the whole app.
- Broken Settings gear icon (a mangled SVG arc path rendered as a tangle of
  loops); replaced with a correct gear.

### Hardening (pre-ship production review)
A multi-angle adversarial review of the whole change set, with every finding
verified against the real system where possible:
- **PF labels rewritten** — pfctl caps rule labels at 63 chars (verified:
  "rule label too long"); the original base64 identity labels could never load.
  Ownership is now a short constant label and rule identity is parsed from
  pfctl's canonical rule text (normalizations captured from a real `pfctl -nvf`
  run: appended `flags S/SA keep state`, bare host IPs, `user = 501`, parenless
  gateway-less `route-to`). Every rendered rule form is accepted by the real
  pfctl parser (parse-only; nothing loaded).
- **Rule identity includes the route-to gateway** — a VPN re-handshake that keeps
  the utun but moves the peer gateway now plans a replace instead of silently
  keeping a stale (blackholing) rule.
- **PF anchor read failures abort mutations** — a transient pfctl error can no
  longer cause a read-modify-write to rewrite the anchor from an empty base and
  drop every other owned rule.
- **`/etc/pf.conf` is written atomically** (same-dir temp + fsync + rename,
  original permissions preserved) — a crash mid-write can't truncate the system
  firewall config. The `pfctl -E` enable reference is token-tracked and released
  (`pfctl -X`) on teardown, so PF's enabled state is restored too.
- **Per-app values are strictly validated on macOS** (uid/username charset) at
  config validation AND in the engine — one bad value can no longer fail the
  whole anchor load (or inject rule tokens).
- **Data-loss guards**: editing a profile no longer drops asn/country rules the
  builder doesn't display; a profiles-only YAML import no longer wipes the
  persisted split-DNS selection; GUI-created profiles get collision-proof IDs
  (rename + recreate could previously overwrite another profile); list renames
  are locked (upsert-by-name would have created a duplicate).
- **Honest status**: when desired state can't be computed (e.g. include mode
  while the VPN is down — matched traffic fail-safes into the tunnel-less
  blackhole rather than leaking), the dashboard now shows Drift "Attention" with
  the reason instead of a false "in sync".
- **Efficiency**: anchor reads are TTL-cached and state broadcasts skip entirely
  when no client is connected (an idle headless daemon no longer forks
  pfctl/netstat every 3 s); the Flows table caps its synchronous render.
- **Error transparency**: daemon refusals now surface their real reason in the
  GUI (not "request failed"), and delete/save flows refresh even when the
  follow-up reconcile fails.

### Notes
- All route/firewall/DNS mutation logic is verified on the fake provider, the
  Linux netns suite, pure round-trip/generator unit tests, and parse-only
  (`pfctl -nf`) acceptance checks against the real pfctl grammar.
- The macOS PF backend was additionally **verified live on real hardware**
  (`scripts/live-pf-test.sh`, run as root by the operator): the `route-to`
  anchor loads into `/dev/pf`, survives a daemon restart with zero drift, and
  panic restores baseline exactly — anchor emptied, `pf.conf` byte-identical,
  and the PF enable token released (PF returned to its prior disabled state).
  The kernel's canonical rule echo matched the parser's test fixtures verbatim.
- GeoIP/ASN rules require a user-supplied MaxMind MMDB.

[0.2.3]: https://github.com/Amirhat/riftroute/releases/tag/v0.2.3
[0.2.2]: https://github.com/Amirhat/riftroute/releases/tag/v0.2.2
[0.2.1]: https://github.com/Amirhat/riftroute/releases/tag/v0.2.1
[0.2.0]: https://github.com/Amirhat/riftroute/releases/tag/v0.2.0
