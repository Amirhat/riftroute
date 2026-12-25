// Command riftrouted is the privileged daemon: it owns route mutation, network
// monitoring, reconciliation, snapshots, the watchdog, persistence, and the
// local UDS API (spec §3.1). It is persistent — its lifetime is not tied to any
// GUI. In M0 it serves the read-only API backed by the fake provider so the
// whole UI/CLI spine can be developed without root or a real network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Amirhat/riftroute/internal/api"
	"github.com/Amirhat/riftroute/internal/buildinfo"
	"github.com/Amirhat/riftroute/internal/core"
	"github.com/Amirhat/riftroute/internal/dnsproxy"
	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/Amirhat/riftroute/internal/killswitch"
	"github.com/Amirhat/riftroute/internal/netmon"
	"github.com/Amirhat/riftroute/internal/perapp"
	"github.com/Amirhat/riftroute/internal/platform"
	"github.com/Amirhat/riftroute/internal/provider"
	"github.com/Amirhat/riftroute/internal/provider/fake"
	"github.com/Amirhat/riftroute/internal/reconcile"
	"github.com/Amirhat/riftroute/internal/routing"
	"github.com/Amirhat/riftroute/internal/safety"
	"github.com/Amirhat/riftroute/internal/splitdns"
	"github.com/Amirhat/riftroute/internal/store"
	"github.com/Amirhat/riftroute/internal/telemetry"
	"github.com/Amirhat/riftroute/internal/tunnel"
	"github.com/Amirhat/riftroute/internal/tunneldns"
	"github.com/Amirhat/riftroute/internal/updater"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		var re restartExit
		if errors.As(err, &re) {
			os.Exit(int(re)) // the service manager restarts us (update / rollback)
		}
		fmt.Fprintln(os.Stderr, "riftrouted:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		socketPath   string
		dbPath       string
		providerName string
		logLevel     string
		pushInterval time.Duration
		autoApply    bool
		pollInterval time.Duration
		showVersion  bool
		allowUIDFlag int
		selfTest     bool
		channel      string
		fakeNoVPN    bool
		telemetryURL string
		fakeTS       string
	)
	flag.StringVar(&socketPath, "socket", "", "Unix domain socket path (default: platform-specific)")
	flag.StringVar(&dbPath, "db", "", "SQLite database path (default: platform-specific)")
	flag.StringVar(&providerName, "provider", "fake", "route provider: fake|auto (M0 default: fake)")
	flag.StringVar(&logLevel, "log", "info", "log level: debug|info|warn|error")
	flag.DurationVar(&pushInterval, "push-interval", 3*time.Second, "state broadcast interval for live UI (0 disables)")
	flag.BoolVar(&autoApply, "auto-apply", true, "reconcile automatically on network changes (VPN up/down, etc.)")
	flag.DurationVar(&pollInterval, "poll-interval", 2*time.Second, "network-change poll interval")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.BoolVar(&selfTest, "selftest", false, "check this binary against a database copy (-db) and exit (used by the updater)")
	flag.StringVar(&channel, "update-channel", "stable", "update channel")
	flag.StringVar(&fakeTS, "fake-tailscale", "", "with -provider fake: a Tailscale beside it, as on Linux: on, or exit (its exit node on)")
	flag.StringVar(&telemetryURL, "telemetry-url", "", "where telemetry reports go (default: the RiftRoute server; set, reports are sent under -provider fake too)")
	flag.BoolVar(&fakeNoVPN, "fake-no-openvpn", false, "with -provider fake: act as if openvpn and strongSwan weren't installed (shows the install help)")
	flag.IntVar(&allowUIDFlag, "allow-uid", -1, "uid permitted to call mutating endpoints (default: current user; the installer sets this to the desktop user so an unprivileged GUI/CLI can control a root daemon)")
	flag.Parse()

	build := buildinfo.Current(version)
	if showVersion {
		fmt.Println(buildinfo.Short(build))
		return nil
	}

	logger := newLogger(logLevel)
	if selfTest {
		return runSelfTest(dbPath, providerName, logger)
	}
	paths := platform.DefaultPaths()
	if socketPath == "" {
		socketPath = paths.Socket
	}
	if dbPath == "" {
		dbPath = paths.DB
	}

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	// One daemon per state directory, decided before anything else runs.
	if err := lockInstance(filepath.Dir(dbPath)); err != nil {
		return err
	}

	// Before the database is opened: confirm, count or roll back an update.
	// The version the updater compares is the one -version prints first
	// ("0.2.6" for a release, "0.2.6-3-gabc1234" for a dev build).
	current := buildinfo.Label(build)
	exe := executable()
	// Update state lives beside the database it goes with (a -db elsewhere
	// keeps a test daemon's update files away from the real ones).
	updateDir := filepath.Dir(dbPath)
	guard, _ := bootGuard(current, exe, updateDir, dbPath, logger)
	if guard.RestartNow {
		return restartExit(updater.RestartExitCode)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	counts = openCounters(st, updateDir)

	prov, err := selectProvider(providerName, logger)
	if err != nil {
		return err
	}
	logger.Info("provider selected", "provider", prov.Name())

	svc := core.New(prov, st, version)
	svc.SetBuild(build, buildinfo.NewWatcher(build))
	proto := safety.NewProtocol(prov, st, safety.RealClock{}, nil, prov.Capabilities().Platform, logger)
	svc.SetHeldRoutes(proto.HeldRoutes) // routes another program keeps removing: drift and doctor say so

	// Crash recovery, step 1: replay the write-ahead journal. Any transaction that
	// was in flight (or on probation) at the last shutdown is reverted to its
	// pre-change state — fail-safe, and the only recovery that works on macOS.
	// Entries this build can't read (written by a newer release before a
	// rollback) are left journaled and reported, never silently dropped.
	reverted, perr := proto.RecoverPending(context.Background())
	if reverted > 0 {
		logger.Info("reverted in-flight transactions on startup (crash recovery)", "count", reverted)
	}
	if perr != nil {
		logger.Warn("pending-tx recovery incomplete", "err", perr)
	}

	// No tunnel is running yet, so the routes a previous run's tunnels left
	// are stale: forget them before step 2 re-adds owned routes — by interface
	// name, and after a reboot a tunnel's utun name may be another VPN's. Their
	// server pins are withdrawn; one that won't delete is retried by the
	// tunnels' resync below. A block-mode tunnel's reject routes are kept for
	// that resync to decide on: the block holds for a tunnel that's wanted
	// again.
	if n, terr := proto.DropTunnelRoutes(context.Background()); terr != nil {
		logger.Warn("could not drop the previous run's tunnel routes", "err", terr)
	} else if n > 0 {
		logger.Info("dropped routes left by the previous run's tunnels", "count", n)
	}

	// Crash recovery, step 2: re-assert/repair owned routes against the kernel
	// (spec §2.5/§13). No-op on a fresh DB.
	if added, removed, rerr := proto.ReconcileOwnership(context.Background()); rerr != nil {
		logger.Warn("ownership reconcile on startup failed", "err", rerr)
	} else if added > 0 || removed > 0 {
		logger.Info("reconciled ownership on startup", "re-added", added, "removed", removed)
	}

	// Auto-apply is a runtime toggle (Settings switch → PUT /autoapply). The
	// persisted choice wins over the flag default so it survives restarts.
	if v, ok, err := st.GetSetting("auto_apply"); err == nil && ok {
		autoApply = v == "true"
	}
	var autoApplyOn atomic.Bool
	autoApplyOn.Store(autoApply)
	svc.SetAutoApply(autoApply)
	// allowUID is the uid permitted to call mutating endpoints. It defaults to the
	// daemon's own uid, but the installer passes -allow-uid <desktop user> so an
	// unprivileged GUI/CLI can drive a root-installed daemon.
	allowUID := uint32(os.Getuid())
	if allowUIDFlag >= 0 {
		allowUID = uint32(allowUIDFlag)
	}
	srv := api.NewServer(svc, st, proto, allowUID, version, logger)
	srv.SetAutoApplyControl(func(on bool) {
		autoApplyOn.Store(on)
		svc.SetAutoApply(on)
		logger.Info("auto-apply toggled", "enabled", on)
	})

	// Fake-only debug hook so auto-apply can be demonstrated against a running
	// daemon by toggling the simulated VPN (never wired for real providers).
	var ks killswitch.Manager = killswitch.New()
	var sdns splitdns.Manager = splitdns.New()
	if fp, ok := prov.(*fake.Provider); ok {
		if fakeTS != "" {
			fp.SetTailscale(true, fakeTS == "exit")
		}
		srv.SetDebugVPN(fp.SetVPN)
		ks = &killswitch.Fake{}        // never touch a real firewall under -provider fake
		sdns = &splitdns.FakeManager{} // never touch real system DNS under -provider fake
	}
	srv.SetKillSwitch(ks)

	// Tunnels: VPN connections RiftRoute runs itself (split only — they
	// never take the default route or DNS). Definitions hold secrets, so they
	// live in a root-only directory beside the DB, not in it.
	var launcher tunnel.Launcher = &tunnel.ExecLauncher{Output: func(name, line string) {
		logger.Debug("openvpn", "tunnel", name, "line", line)
	}}
	var wireguard tunnel.WGSystem // this OS's
	var ike tunnel.IKELauncher = &tunnel.ExecIKELauncher{Output: func(name, line string) {
		logger.Debug("charon-cmd", "tunnel", name, "line", line)
	}}
	l2tpEnv := tunnel.SystemL2TP(logger) // L2TP/IPsec: one charon for every tunnel
	if fp, ok := prov.(*fake.Provider); ok {
		launcher = &tunnel.FakeLauncher{ // never run a real openvpn under -provider fake
			OnUp:    func(iface, ip string) { fp.SetTunnelIface(iface, ip, true) },
			OnDown:  func(iface, ip string) { fp.SetTunnelIface(iface, ip, false) },
			Missing: fakeNoVPN,
		}
		// …nor create a real WireGuard interface.
		wireguard = tunnel.NoWireGuard{Why: "WireGuard tunnels don't run under -provider fake (they would create a real interface)"}
		ike = &tunnel.FakeIKE{ // …nor a real charon-cmd
			OnUp:    func(iface, ip string) { fp.SetTunnelIface(iface, ip, true) },
			OnDown:  func(iface, ip string) { fp.SetTunnelIface(iface, ip, false) },
			Missing: fakeNoVPN,
		}
		// …nor a real charon or TUN for L2TP: an in-process L2TP server.
		l2tpEnv = tunnel.FakeL2TP(func(iface, ip string) { fp.SetTunnelIface(iface, ip, true) },
			func(iface, ip string) { fp.SetTunnelIface(iface, ip, false) })
	}
	var rec *reconcile.Reconciler // assigned below; tunnels only apply once it exists
	// Tunnel state changes come in bursts (every openvpn STATE line) and
	// arrive on a management reader, which must not wait for a full State
	// build: coalesce them onto one broadcaster.
	stateKick := make(chan struct{}, 1)
	broadcastSoon := func() {
		select {
		case stateKick <- struct{}{}:
		default:
		}
	}
	go func() { // for the life of the process
		for range stateKick {
			srv.BroadcastState(context.Background())
		}
	}()
	// A full tunnel's DNS: the system's DNS is changed while one is
	// connected (never under -provider fake). What a run that crashed left
	// is put back first, before any tunnel comes up.
	var tunnelDNS tunneldns.Applier = &tunneldns.Fake{}
	var tunnelProbe tunnel.Prober // nil: the real one, through the tunnel
	if providerName != "fake" {
		tunnelDNS = tunneldns.New(filepath.Dir(dbPath), logger)
	} else {
		// A fake tunnel carries nothing to ask through.
		tunnelProbe = func(context.Context, []netip.Addr) bool { return true }
	}
	if tunnelDNS != nil {
		rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := tunnelDNS.Recover(rctx); err != nil {
			logger.Warn("a previous run's tunnel DNS not restored", "err", err)
		}
		rcancel()
	}
	tunnels, err := tunnel.New(tunnel.Options{
		Dir:       filepath.Join(filepath.Dir(dbPath), "tunnels"),
		Launcher:  launcher,
		WireGuard: wireguard,
		IKE:       ike,
		L2TP:      l2tpEnv,
		Owned: func() []domain.ManagedRoute {
			owned, _ := st.ListOwned()
			return owned
		},
		Ifaces:    prov.Interfaces,
		Protected: svc.TunnelProtected,
		Routes: func(ctx context.Context) ([]domain.Route, error) {
			v4, err := prov.ListRoutes(ctx, domain.FamilyV4)
			if err != nil {
				return nil, err
			}
			v6, _ := prov.ListRoutes(ctx, domain.FamilyV6) // v4-only hosts: none
			return append(v4, v6...), nil
		},
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		Apply: func(ctx context.Context) error {
			if rec == nil {
				return errors.New("daemon still starting")
			}
			// Refused during a panic: the applier retries once it's done,
			// which also covers a tunnel connected while it ran.
			return rec.ApplyTunnels(ctx)
		},
		OnChange: broadcastSoon,
		Count:    counts.Inc,
		DNS:      tunnelDNS,
		Probe:    tunnelProbe,
		Log:      logger,
	})
	if err != nil {
		return fmt.Errorf("tunnels: %w", err)
	}
	defer tunnels.Shutdown()
	svc.SetTunnels(tunnels.Inputs, tunnels.List)
	svc.SetTunnelEngine(launcher.Engine)
	srv.SetTunnels(tunnels)
	srv.InitKillSwitch(context.Background())
	svc.OnDNSFailure(func() { counts.Inc(telemetry.KeyDNSFailures) })

	// Wildcard DNS learner (spec §5.1 "*.domain"): a loopback forwarder the
	// wildcard apexes are pointed at via split-DNS resolver files. Answers
	// passing through teach the engine real subdomain IPs; learning persists
	// across restarts and each new answer kicks a (auto-apply-gated) reconcile.
	wildStore := dnsproxy.NewAnswerStore(256)
	if v, ok, err := st.GetSetting("wildcard_learned"); err == nil && ok {
		if lerr := wildStore.Load([]byte(v)); lerr != nil {
			logger.Warn("wildcard learned-answer load failed", "err", lerr)
		}
	}
	persistLearned := func() {
		if data, err := wildStore.Marshal(); err == nil {
			_ = st.SetSetting("wildcard_learned", string(data))
		}
	}
	// Persistence is coalesced (a DNS flood could otherwise thrash the DB with
	// full-blob writes): learned answers set a dirty flag; a maintenance loop
	// flushes it and expires stale entries. learnKick debounces the reconcile.
	var learnedDirty atomic.Bool
	var lastLearnerReady atomic.Bool
	learnKick := make(chan struct{}, 1)
	// recordLearned is the single sink for both passively-observed answers (the
	// proxy's learn callback) and proactively pre-warmed ones (prewarm).
	recordLearned := func(rule, fqdn string, addrs []netip.Addr) {
		if wildStore.Add(rule, fqdn, addrs) {
			learnedDirty.Store(true)
			logger.Info("wildcard subdomain learned", "rule", rule, "name", fqdn, "addrs", len(addrs))
			select {
			case learnKick <- struct{}{}:
			default:
			}
		}
	}
	proxy := dnsproxy.New(logger, recordLearned)
	svc.SetWildcardIPs(wildStore.IPs)
	svc.SetWildcardStatus(proxy.Active)

	// prewarm proactively resolves each wildcard's apex + a common-subdomain
	// wordlist itself (bounded concurrency, directly against the upstreams), so
	// their routes are installed BEFORE anything connects — independent of the
	// browser's DNS (fixes the first-connection race and browsers that resolve
	// over DoH, bypassing our scoped resolver). Reactive learning still covers
	// any subdomain not in the list. Runs async; safe to call repeatedly.
	prewarm := func() {
		if ready, _ := proxy.Ready(); !ready {
			return
		}
		rules := svc.WildcardRules()
		if len(rules) == 0 {
			return
		}
		type job struct{ rule, fqdn string }
		var jobs []job
		for _, rule := range rules {
			apex := domain.DomainRuleHost(rule)
			jobs = append(jobs, job{rule, apex})
			for _, lbl := range dnsproxy.CommonSubdomainLabels {
				jobs = append(jobs, job{rule, lbl + "." + apex})
			}
		}
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, j := range jobs {
			wg.Add(1)
			sem <- struct{}{}
			go func(j job) {
				defer func() { <-sem; wg.Done() }()
				if addrs := proxy.Resolve(j.fqdn); len(addrs) > 0 {
					recordLearned(j.rule, j.fqdn, addrs)
				}
			}(j)
		}
		wg.Wait()
	}

	// ONE owner of the resolver-file dir: user split-DNS + the learner's
	// wildcard entries write through the same composed manager. Learner entries
	// are emitted only when the proxy is READY (serving AND has an upstream to
	// forward to) — otherwise a resolver file would blackhole those domains.
	composedDNS := splitdns.NewComposed(sdns, func() []domain.SplitDNSRoute {
		ready, port := proxy.Ready()
		if !ready {
			return nil
		}
		var out []domain.SplitDNSRoute
		for _, apex := range proxy.Apexes() {
			out = append(out, domain.SplitDNSRoute{Domain: apex, Resolver: "127.0.0.1", Port: port})
		}
		return out
	})
	srv.SetSplitDNS(composedDNS)

	// Wildcard subdomain learning needs a per-domain resolver mechanism the
	// proxy can be pointed at: macOS resolver files, Linux systemd-resolved
	// (resolvectl), or the fake manager in dev. Absent that, wildcards route
	// their apex only.
	wildcardCapable := map[string]bool{"resolver-files": true, "resolvectl": true, "fake": true}[sdns.Backend()]
	syncWildcards := func(ctx context.Context) {
		rules := svc.WildcardRules()
		if wildStore.Prune(rules) {
			persistLearned()
		}
		if len(rules) == 0 || !wildcardCapable {
			proxy.SetWildcards(nil)
			proxy.Stop()
			_ = composedDNS.Resync(ctx) // drop any learner resolver files
			if len(rules) > 0 && !wildcardCapable {
				logger.Warn("wildcard subdomain learning unavailable on this platform — routing apex domains only",
					"backend", sdns.Backend(), "rules", len(rules))
			}
			return
		}
		if _, err := proxy.Start(); err != nil {
			logger.Warn("wildcard DNS learner failed to start", "err", err)
			return
		}
		if dnsCfg, err := prov.DNSConfig(ctx); err == nil {
			proxy.SetUpstreams(dnsCfg.Servers)
		}
		proxy.SetWildcards(rules)
		ready, _ := proxy.Ready()
		lastLearnerReady.Store(ready)
		// Ready gates resolver-file install (see composedDNS extra()): with no
		// upstream to forward to, we route apex-only rather than blackhole.
		if !ready {
			logger.Warn("wildcard learner has no upstream resolver — routing apex domains only until DNS is configured",
				"rules", len(rules))
		}
		if err := composedDNS.Resync(ctx); err != nil {
			logger.Warn("wildcard resolver files not applied (apex-only routing)", "err", err)
		}
		go prewarm() // proactively populate common subdomains for the new rule set
	}

	// refreshLearnerDNS keeps the proxy's upstreams current as the system's
	// resolvers change (VPN up/down swaps them), and installs/removes the
	// scoped resolver files when readiness flips — so a learner that started
	// before DNS was configured begins forwarding (and stops routing apex-only)
	// without waiting for a profile edit. Cheap: SetUpstreams is a slice swap;
	// a Resync only happens on a readiness transition (resolver-file content
	// depends on the apex+port, not the upstream set).
	refreshLearnerDNS := func(ctx context.Context) {
		if active, _ := proxy.Active(); !active {
			return
		}
		if dnsCfg, err := prov.DNSConfig(ctx); err == nil {
			proxy.SetUpstreams(dnsCfg.Servers)
		}
		ready, _ := proxy.Ready()
		if lastLearnerReady.Swap(ready) != ready {
			logger.Info("wildcard learner readiness changed", "ready", ready)
			if err := composedDNS.Resync(ctx); err != nil {
				logger.Warn("wildcard resolver resync failed", "err", err)
			}
		}
	}

	// Per-app classification (Linux cgroup→fwmark): keep the nft marker in sync
	// with the enabled include-mode profiles' app rules. The engine emits the
	// `ip rule fwmark → table` half; without this half a per-app rule matched
	// nothing. Change-detected so repeat notifications don't re-exec nft.
	var marker perapp.Marker = perapp.New()
	if _, ok := prov.(*fake.Provider); ok {
		marker = &perapp.FakeMarker{} // never touch real nftables under -provider fake
	}
	var lastMarked atomic.Value
	lastMarked.Store("")
	syncPerApp := func(ctx context.Context) {
		if !prov.Capabilities().PerAppRouting {
			return
		}
		cgs := svc.AppCgroups()
		key := strings.Join(cgs, "\n")
		if lastMarked.Load() == key {
			return
		}
		var err error
		if len(cgs) == 0 {
			err = marker.Unmark(ctx)
		} else {
			err = marker.Mark(ctx, cgs, routing.ModelBMark)
		}
		if err != nil {
			logger.Warn("per-app marker sync failed", "err", err, "cgroups", len(cgs))
			return
		}
		lastMarked.Store(key)
		logger.Info("per-app marker synced", "cgroups", len(cgs), "backend", marker.Backend())
	}
	syncPerApp(context.Background()) // startup: re-assert after restart
	srv.SetOnProfilesChanged(func(ctx context.Context) {
		syncPerApp(ctx)
		syncWildcards(ctx)
	})
	// Panic takes the tunnels down first — before its flush, while it refuses
	// every apply — so a tunnel going down can't re-add the surviving
	// tunnels' routes after the flush (their withdrawals are refused; the
	// flush removes the routes, and the manager's retry then has nothing to do).
	srv.SetBeforePanic(func(context.Context) {
		tunnels.DisconnectAll() // back to baseline: no tunnel, no tunnel routes
	})
	// Panic restores the DNS baseline alongside routes/PF: stop the learner and
	// rewrite resolver files to the user selection only (dropping the learner's
	// proxy-pointing entries), so nothing dangles at a stopped proxy. The learner
	// re-establishes on the next profile change / restart if still wanted.
	srv.SetOnPanic(func(ctx context.Context) {
		proxy.SetWildcards(nil)
		proxy.Stop()
		lastLearnerReady.Store(false)
		if err := composedDNS.ApplyUserOnly(ctx); err != nil {
			logger.Warn("panic: could not drop learner resolver files", "err", err)
		}
	})

	// Re-apply the persisted split-DNS selection so per-domain resolvers survive
	// a daemon restart (best-effort; an empty/unset selection is a no-op), then
	// bring the wildcard learner up for any configured "*." rules.
	if routes, err := st.LoadSplitDNS(); err != nil {
		logger.Warn("split-dns load on startup failed", "err", err)
	} else if len(routes) > 0 {
		if err := composedDNS.Apply(context.Background(), routes); err != nil {
			logger.Warn("split-dns re-apply on startup failed", "err", err)
		} else {
			logger.Info("re-applied persisted split-DNS", "routes", len(routes))
		}
	}
	syncWildcards(context.Background())

	ln, err := listen(socketPath, logger)
	if err != nil {
		return err
	}
	if providerName != "fake" {
		// The socket is ours: we're the one daemon. A charon a crashed one left
		// goes now (L2TP/IPsec).
		tunnel.StopLeftoverCharon(logger)
	}
	// When serving a different uid than our own (root daemon ↔ desktop-user GUI),
	// hand socket ownership to that user so it can connect; writes stay gated by
	// peer-cred authz (allowUID). Same-uid (dev) keeps the default 0600.
	if int(allowUID) != os.Getuid() {
		if err := os.Chown(socketPath, int(allowUID), -1); err != nil {
			logger.Warn("chown socket to allow-uid failed", "uid", allowUID, "err", err)
		} else if err := os.Chmod(socketPath, 0o660); err != nil {
			logger.Warn("chmod socket failed", "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Updates: the updater restarts the daemon (via restartCode) into a new
	// binary; the boot guard confirms this start once it's serving.
	var restartCode atomic.Int32
	upd, uerr := newUpdater(ctx, st, proto, current, exe, updateDir, dbPath, providerName, channel, &restartCode, stop, logger)
	guard.OnConfirm = func() { counts.Inc(telemetry.KeyInstalled) }
	if uerr != nil {
		logger.Warn("updater unavailable", "err", uerr)
	} else {
		srv.SetUpdater(upd)
		svc.SetUpdateStatus(upd.Status)
		guard.OnConfirm = func() {
			counts.Inc(telemetry.KeyInstalled)
			upd.Reload()
		}
		go supervise(ctx, logger, "updater", upd.Run)
	}
	go confirmWhenServing(ctx, guard, socketPath)

	// Telemetry: the anonymous daily report (docs/telemetry.md). Its preview
	// and notice work everywhere; it's sent from a real daemon (or to a
	// -telemetry-url given for testing).
	sender := newSender(telemetryDeps{
		st: st, tunnels: tunnels, ks: ks, autoApply: autoApplyOn.Load,
		app: telemetry.NewApp(version, channel, installedService(exe)),
	}, telemetryURL, logger)
	srv.SetTelemetry(sender)
	svc.SetTelemetryNotice(sender.NoticeDue)
	if p := svc.Preferences(); p.Telemetry != domain.TelemetryOff {
		logger.Info("telemetry is on: an anonymous daily report (see `riftroute telemetry show`; `riftroute telemetry off` stops it)",
			"level", p.Telemetry)
	}
	if providerName != "fake" || telemetryURL != "" {
		go supervise(ctx, logger, "telemetry", sender.Run)
	}

	if pushInterval > 0 {
		go supervise(ctx, logger, "broadcast", func(c context.Context) { broadcastLoop(c, srv, pushInterval) })
	}

	// Auto-apply: watch for network changes and reconcile safely (guard kept,
	// manual confirm skipped). Routing keeps working with no UI open (spec §3.1).
	// The loops ALWAYS run and gate each pass on the runtime toggle — so flipping
	// auto-apply on from Settings takes effect immediately, without a daemon
	// restart. Each loop is supervised: a panic is recovered + the loop restarted,
	// so a single bad snapshot can never crash the daemon (which would kill an
	// armed watchdog and strand the user).
	poller := netmon.NewPoller(prov, pollInterval)
	rec = reconcile.New(svc, proto, logger, 500*time.Millisecond, autoApplyOn.Load)
	// A transaction on probation settling is when a tunnel apply it refused
	// can go through, and when a rollback may have withdrawn routes the
	// tunnels still want: re-apply them then.
	proto.SetOnSettled(tunnels.Kick)
	go supervise(ctx, logger, "poller", poller.Run)
	go supervise(ctx, logger, "reconciler", func(c context.Context) { rec.Run(c, poller.Events()) })
	go supervise(ctx, logger, "domain-reresolve", func(c context.Context) { domainReresolveLoop(c, svc, rec, logger) })
	// Learned wildcard answers → reconcile (debounced to batch lookup bursts;
	// gated on auto-apply inside rec.Reconcile — with it off, drift shows).
	go supervise(ctx, logger, "wildcard-learn", func(c context.Context) {
		for {
			select {
			case <-c.Done():
				return
			case <-learnKick:
				timer := time.After(700 * time.Millisecond)
			drain:
				for {
					select {
					case <-learnKick:
					case <-timer:
						break drain
					case <-c.Done():
						return
					}
				}
				if _, err := rec.Reconcile(c); err != nil {
					logger.Warn("wildcard-learn reconcile skipped", "err", err)
				}
			}
		}
	})
	// Wildcard maintenance: expire stale learned addresses (bounding the route
	// table) and flush the coalesced dirty flag to the DB — so a burst of
	// lookups produces at most one persist per tick, not one per answer.
	go supervise(ctx, logger, "wildcard-maint", func(c context.Context) {
		tick := time.NewTicker(60 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-c.Done():
				return
			case <-tick.C:
				refreshLearnerDNS(c) // track resolver changes (VPN up/down)
				go prewarm()         // refresh common subdomains + discover new IPs
				expired := wildStore.GC()
				if expired || learnedDirty.Swap(false) {
					persistLearned()
				}
				if expired {
					select {
					case learnKick <- struct{}{}: // routes changed → reconcile
					default:
					}
				}
			}
		}
	})
	// Kill switch re-sync: follow VPNs onto new interfaces and the bypass set
	// as profiles change, and (on_drop mode) block the moment the VPN's
	// routes vanish — routing-socket events wake it at once, the tick is the
	// fallback and reads the counters. No-op while the kill switch is off.
	const kickGap = 500 * time.Millisecond
	go supervise(ctx, logger, "killswitch-sync", func(c context.Context) {
		c, cancel := context.WithCancel(c) // a restart after a panic closes this run's socket
		defer cancel()
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		changes := netmon.RouteChanges(c)
		for {
			select {
			case <-c.Done():
				return
			case <-t.C:
				srv.SyncKillSwitch(c)
			case _, ok := <-changes:
				if !ok {
					changes = nil // the socket failed: the tick carries on
					continue
				}
				srv.KickKillSwitch(c)
				// At most one look per kickGap: a VPN going down is a burst
				// (routes, addresses, link), and any local user can make the
				// kernel send messages. What arrives meanwhile is coalesced
				// into one more look right after.
				time.Sleep(kickGap)
			}
		}
	})
	logger.Info("auto-apply loops running", "enabled", autoApplyOn.Load(), "poll", pollInterval)
	// A server pin the startup drop couldn't withdraw is still recorded:
	// withdraw it through the protocol — ungated by auto-apply, like every
	// tunnel change, and retried if refused for now — before auto-connect
	// brings tunnels back.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				counts.Inc(telemetry.KeyPanics)
				logger.Error("recovered panic starting tunnels", "panic", r)
			}
		}()
		if svc.OwnsTunnelRoutes(ctx) {
			logger.Info("withdrawing routes left by the previous run's tunnels")
			tunnels.Resync(ctx)
		}
		if ctx.Err() == nil {
			tunnels.StartAuto()
		}
	}()

	logger.Info("riftrouted listening", "socket", socketPath, "db", dbPath, "version", version,
		"build", buildinfo.Short(build), "uid", allowUID)
	serveErr := srv.Serve(ctx, ln)

	// Tunnels first: their routes are withdrawn on the way down (tunnel
	// applies commit at once). A restart the daemon does on its own (an
	// update, a rollback) brings the connected ones back; an update keeps a
	// block-mode tunnel's block meanwhile, a rollback withdraws it (the
	// previous version may not know reject routes).
	if restartCode.Load() != 0 {
		tunnels.RememberForRestart(upd == nil || !upd.RollingBack())
	}
	tunnels.Shutdown()

	// Graceful shutdown: resolve any in-flight transactions (commit auto-applied,
	// roll back unconfirmed) so a clean reboot doesn't trip crash-recovery. An
	// actual crash never reaches here, leaving the journal for RecoverPending.
	proto.ShutdownResolve()

	// Never leave resolver files pointing at a proxy that no longer exists —
	// that would break DNS for those domains until the daemon returns.
	_ = composedDNS.ApplyUserOnly(context.Background())
	proxy.Stop()
	// Flush any learned answers not yet persisted by the maintenance tick.
	if learnedDirty.Load() {
		persistLearned()
	}

	// Clean up the socket so the next launch starts fresh (spec/AGENTS §4).
	_ = os.Remove(socketPath)
	// A clean end: the counters kept, the next start not counted unclean.
	_ = counts.Flush()
	_ = os.Remove(runMarker(updateDir))
	if code := restartCode.Load(); code != 0 {
		logger.Info("riftrouted stopped to restart into an update or rollback")
		return restartExit(code)
	}
	if serveErr != nil {
		return serveErr
	}
	logger.Info("riftrouted stopped")
	return nil
}

// supervise runs a long-lived loop, recovering from panics and restarting it
// (with a short backoff) until ctx is done. A panic in one background loop must
// never crash the daemon — that would tear down every goroutine, including an
// armed watchdog mid-transaction, and strand the user.
func supervise(ctx context.Context, logger *slog.Logger, name string, fn func(context.Context)) {
	for ctx.Err() == nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					counts.Inc(telemetry.KeyPanics)
					logger.Error("recovered panic in loop; restarting", "loop", name, "panic", r)
				}
			}()
			fn(ctx)
		}()
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// listen creates the UDS listener, removing any stale socket and locking down
// permissions to 0600 (defense in depth on top of peer-cred authz).
func listen(socketPath string, logger *slog.Logger) (net.Listener, error) {
	if _, err := os.Stat(socketPath); err == nil {
		// A stale socket from a crashed instance, or a live one. Probe it; if a
		// daemon answers, refuse rather than clobber it.
		if c, derr := net.DialTimeout("unix", socketPath, 300*time.Millisecond); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("another riftrouted appears to be running at %s", socketPath)
		}
		logger.Warn("removing stale socket", "socket", socketPath)
		_ = os.Remove(socketPath)
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	return ln, nil
}

func selectProvider(name string, logger *slog.Logger) (provider.RouteProvider, error) {
	switch name {
	case "fake":
		return fake.New(), nil
	case "auto", "real":
		p := realProvider()
		if p.Name() == "unsupported" {
			logger.Warn("no native provider for this platform; falling back to unsupported (reads will error)")
		}
		return p, nil
	default:
		return nil, fmt.Errorf("unknown provider %q (want fake|auto)", name)
	}
}

func broadcastLoop(ctx context.Context, srv *api.Server, interval time.Duration) {
	// M0 liveness: periodically push state so the UI's uptime/clock advances and
	// the SSE→Wails→TanStack pipeline is exercised. Replaced by change-driven
	// events once netmon lands (M3).
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			srv.BroadcastState(ctx)
		}
	}
}

// domainReresolveLoop periodically re-resolves domain rules; when a CDN's
// addresses change it reconciles so the managed routes follow (spec §6).
func domainReresolveLoop(ctx context.Context, svc *core.Service, rec *reconcile.Reconciler, logger *slog.Logger) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if svc.RefreshDomains(ctx) {
				logger.Info("domain addresses changed; reconciling")
				_, _ = rec.Reconcile(ctx)
			}
		}
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
