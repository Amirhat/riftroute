package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/Amirhat/riftroute/internal/killswitch"
)

// killSwitchConfig derives what the kill switch lets user apps reach outside
// the tunnel from live state (see killswitch.Derive).
func (s *Server) killSwitchConfig(ctx context.Context) killswitch.Config {
	ifaces, _ := s.svc.Interfaces(ctx)
	var (
		gw      netip.Addr
		uplinks []string
	)
	if g, ifn, err := s.svc.Provider().DefaultGateway(ctx, domain.FamilyV4); err == nil {
		gw, uplinks = g, append(uplinks, ifn)
	}
	// The IPv6 default can leave through a different interface than IPv4.
	if _, ifn, err := s.svc.Provider().DefaultGateway(ctx, domain.FamilyV6); err == nil {
		uplinks = append(uplinks, ifn)
	}
	var owned []domain.ManagedRoute
	if s.store != nil {
		owned, _ = s.store.ListOwned()
	}
	return killswitch.Derive(ifaces, gw, uplinks, owned)
}

// killSwitchKey persists the user's on/off choice: rules don't survive a
// reboot (pf anchors and nftables live in the kernel), so the daemon restores
// them from this at startup.
const killSwitchKey = domain.SettingKillSwitch

// ksCheckDelay is how long turning the kill switch on waits before reading
// its counters to see whether it cut the VPN's own connection.
var ksCheckDelay = 2 * time.Second

// ksBlockFailedNotice is shown while on_drop should be blocking but can't
// load its rules: State would otherwise say it is only watching.
const ksBlockFailedNotice = "The kill switch couldn't block your apps after your VPN went down and keeps " +
	"retrying: until it succeeds, apps can reach the internet outside the VPN."

// ksOnDropNotice is shown when always-mode blocking had to give way to the
// VPN: the kill switch stays on, blocking only when the VPN drops.
const ksOnDropNotice = "Your VPN's own connection runs as your user account (for example Windscribe in " +
	"WireGuard mode), so blocking all the time was cutting it. The kill switch is still on, now blocking " +
	"only when the VPN drops or its traffic stalls; while the VPN is up it doesn't stop IPv6 or apps " +
	"going around it. Turn the kill switch on again to retry blocking all the time."

// vpnBlocked is what the kill switch refused in the families the main VPN
// carries: there apps go through the tunnel, so blocked traffic is the VPN's
// own. IPv6 refused while the VPN carries only IPv4 is apps leaking — the
// kill switch doing its job, never a reason to let go — unless the network
// has no IPv4 path (IPv6-only, NAT64): then the VPN's own connection is IPv6.
func (s *Server) vpnBlocked(ctx context.Context) (uint64, error) {
	v4, v6, err := s.killSwitch.Blocked(ctx)
	if err != nil {
		return 0, err
	}
	if _, _, noV4 := s.svc.Provider().DefaultGateway(ctx, domain.FamilyV4); noV4 != nil || s.svc.MainVPNCarriesV6(ctx) {
		v4 += v6
	}
	return v4, nil
}

// cutsVPN gives the kill switch a moment after (re)loading and reports
// whether it is cutting the main VPN's own connection: it blocked traffic the
// VPN carries, and the VPN went silent meanwhile. Caller holds ksMu.
func (s *Server) cutsVPN(ctx context.Context) bool {
	s.ksWatch = vpnWatch{}
	s.vpnSilent(ctx) // first look
	select {
	case <-ctx.Done():
		return false
	case <-time.After(ksCheckDelay):
	}
	silent := s.vpnSilent(ctx)
	n, err := s.vpnBlocked(ctx)
	return err == nil && n > 0 && silent
}

// vpnSilent looks at the main VPN's counters and reports whether, since the
// last look, traffic went into it and nothing came back: what a VPN whose
// own connection is being cut looks like. Blocked packets alone never say
// that — any app can bind a socket to Wi-Fi, and a VPN that reconnected
// between looks is a new interface (or restarted counters), never silent.
// The main VPN is the one carrying the catch-all route: any VPN-looking
// interface being up isn't enough (macOS always has system utuns up, which
// once made a dropped VPN's blocked apps look like "the VPN being cut").
// Caller holds ksMu.
func (s *Server) vpnSilent(ctx context.Context) bool {
	vpn := s.svc.MainVPN(ctx)
	s.ksWatch.track(vpn)
	if vpn == "" {
		return false
	}
	rx, tx, err := s.ksCounters(vpn)
	if err != nil {
		return false // can't tell: keep blocking
	}
	s.ksWatch.observe(rx, tx, s.ksNow())
	return s.ksWatch.silent
}

// fallBackToOnDrop: always-mode blocking was cutting the VPN's own
// connection, so the kill switch switches to on_drop — never cutting a
// working VPN, still blocking when it drops — and says why (Settings and
// Diagnostics show it; History logs it). Only until the user's next choice
// or a restart: it never replaces their saved mode. If it can't be recorded
// (State would show a mode not in force), it keeps blocking. Caller holds
// ksMu.
func (s *Server) fallBackToOnDrop(ctx context.Context) {
	if s.store != nil {
		if err := s.store.SetSetting(domain.SettingKillSwitchModeAuto, string(domain.KillSwitchOnDrop)); err != nil {
			s.log.Warn("kill switch: switching to on_drop not recorded; keeps blocking", "err", err)
			return
		}
	}
	s.ksMode, s.ksWatch = domain.KillSwitchOnDrop, vpnWatch{}
	s.ksEngaged, s.ksLast = false, killswitch.Config{}
	if err := s.killSwitch.Standby(ctx); err != nil {
		// The rules stay loaded: the next sync sees them and lifts them.
		s.log.Warn("kill switch: lifting the block failed; retrying", "err", err)
	}
	s.setKillSwitchNotice(ksOnDropNotice)
	s.audit("on_drop", ksOnDropNotice)
	s.log.Warn("kill switch: blocking all the time was cutting the VPN's own connection (user-level VPN transport); now blocking only when the VPN drops")
}

func (s *Server) audit(result, reason string) {
	if s.store != nil {
		_, _ = s.store.AppendAudit(domain.AuditEvent{Actor: domain.ActorDaemon, Action: "killswitch",
			Result: result, Reason: reason})
	}
}

func (s *Server) setKillSwitchNotice(v string) { s.setSetting(domain.SettingKillSwitchNotice, v) }

func (s *Server) setSetting(k, v string) {
	if s.store != nil {
		if err := s.store.SetSetting(k, v); err != nil {
			s.log.Warn("kill switch setting not persisted", "key", k, "err", err)
		}
	}
}

// chooseKillSwitchMode applies an explicit request: the named mode, else
// the user's saved one. Either way it ends an automatic fallback, and a
// changed mode starts its VPN watch afresh. Nothing changes unless it's
// recorded, so State never shows a mode not in force. Caller holds ksMu.
func (s *Server) chooseKillSwitchMode(m domain.KillSwitchMode) error {
	if s.store != nil {
		if err := s.store.SetSetting(domain.SettingKillSwitchModeAuto, ""); err != nil {
			return err
		}
		if m != "" {
			if err := s.store.SetSetting(domain.SettingKillSwitchMode, string(m)); err != nil {
				return err
			}
		}
	}
	if m = s.svc.KillSwitchMode(); m != s.ksMode {
		s.ksMode, s.ksWatch = m, vpnWatch{}
	}
	return nil
}

func (s *Server) persistKillSwitch(on bool) {
	if s.store == nil {
		return
	}
	v := "false"
	if on {
		v = "true"
	}
	if err := s.store.SetSetting(killSwitchKey, v); err != nil {
		s.log.Warn("kill switch choice not persisted", "err", err)
	}
}

func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	if s.killSwitch == nil {
		writeErr(w, http.StatusNotImplemented, errors.New("kill switch unavailable"))
		return
	}
	var req struct {
		Enabled bool                  `json:"enabled"`
		Mode    domain.KillSwitchMode `json:"mode,omitempty"` // empty: keep the current one
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Mode != "" && !req.Mode.Valid() {
		writeErr(w, http.StatusBadRequest, errors.New(`kill switch mode must be "always" or "on_drop"`))
		return
	}
	ctx := r.Context()
	s.ksMu.Lock()
	if err := s.chooseKillSwitchMode(req.Mode); err != nil {
		s.ksMu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	s.setKillSwitchNotice("") // an explicit choice clears the last notice
	s.ksBlockFailing = false
	var err error
	switch {
	case !req.Enabled:
		if err = s.killSwitch.Disable(ctx); err == nil {
			s.ksWant, s.ksEngaged, s.ksWatch = false, false, vpnWatch{}
			s.persistKillSwitch(false)
		}
	case s.ksMode == domain.KillSwitchOnDrop:
		// Rules already loaded (blocking now, or always mode's) stay until
		// syncOnDrop decides: lifting them first would open a gap while the
		// VPN is down. Otherwise hook in now, so blocking on a drop is one
		// anchor load.
		if s.ksEngaged = s.killSwitch.Status(ctx).Loaded; !s.ksEngaged {
			s.ksLast = killswitch.Config{}
			err = s.killSwitch.Standby(ctx)
		}
		if err == nil {
			s.ksWant = true
			s.persistKillSwitch(true)
			s.syncOnDrop(ctx, false) // the VPN may be down right now
		}
	default:
		cfg := s.killSwitchConfig(ctx)
		if err = s.killSwitch.Enable(ctx, cfg); err == nil {
			s.ksWant, s.ksEngaged, s.ksLast, s.ksBlocked, s.ksStrikes = true, false, cfg, 0, 0
			s.persistKillSwitch(true)
			if s.cutsVPN(ctx) {
				// Never cut a working VPN, and never leave the user unguarded:
				// watch it instead, and block when it drops.
				s.fallBackToOnDrop(context.WithoutCancel(ctx))
			}
		}
	}
	on, mode, blocking := s.killSwitchView(ctx)
	s.ksMu.Unlock()
	s.BroadcastState(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kill_switch": on, "mode": mode, "blocking": blocking,
		"backend": s.killSwitch.Backend()})
}

// killSwitchView is what the API reports: on (the user's choice, as in
// State), the mode in force, and whether rules are in force. Caller holds
// ksMu.
func (s *Server) killSwitchView(ctx context.Context) (on bool, mode domain.KillSwitchMode, blocking bool) {
	blocking, _ = s.killSwitch.Enabled(ctx)
	return s.ksWant || (blocking && s.ksMode == domain.KillSwitchAlways), s.ksMode, blocking
}

// InitKillSwitch runs once at daemon start and restores the user's saved
// choice — kernel rules don't survive a reboot, and apps start at login before
// the VPN connects. Saved "on": (re)applied with current rules (if that fails
// now, e.g. no network yet, the re-sync keeps trying); in on_drop mode, armed
// and blocking only while the VPN is down. Otherwise, rules still loaded (the
// pre-fix macOS anchor nothing referenced, which never saved a choice) are
// cleared rather than suddenly enforced.
func (s *Server) InitKillSwitch(ctx context.Context) {
	if s.killSwitch == nil {
		return
	}
	want := false
	if s.store != nil {
		v, _, _ := s.store.GetSetting(killSwitchKey)
		want = v == "true"
	}
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	// A restart ends an automatic fallback: always mode is tried again (and
	// falls back again only if it really cuts the VPN).
	s.setSetting(domain.SettingKillSwitchModeAuto, "")
	s.ksMode = s.svc.KillSwitchMode()
	if want && s.ksMode == domain.KillSwitchOnDrop {
		s.ksWant = true
		s.ksEngaged = s.killSwitch.Status(ctx).Loaded // a previous run may have left it blocking
		if !s.ksEngaged {
			if err := s.killSwitch.Standby(ctx); err != nil {
				s.log.Warn("kill switch: arming on startup failed; blocking still loads on a drop", "err", err)
			}
		}
		s.syncOnDrop(ctx, false)
		s.log.Info("kill switch restored on startup", "mode", s.ksMode, "blocking", s.ksEngaged)
		return
	}
	if want {
		s.ksWant = true
		cfg := s.killSwitchConfig(ctx)
		if err := s.killSwitch.Enable(ctx, cfg); err != nil {
			s.log.Warn("kill switch: restoring on startup failed; will keep retrying", "err", err)
			return
		}
		s.ksLast = cfg
		s.log.Info("kill switch restored on startup")
		return
	}
	switch st := s.killSwitch.Status(ctx); {
	case st.Effective:
		// In force without a saved choice: a previous version that never
		// persisted it (Linux's nftables table was always enforced). Keep it.
		s.ksWant = true
		s.persistKillSwitch(true)
		cfg := s.killSwitchConfig(ctx)
		if err := s.killSwitch.Enable(ctx, cfg); err == nil {
			s.ksLast = cfg
		}
		s.log.Info("kill switch in force from a previous version; kept on")
		return
	case st.Loaded:
		if err := s.killSwitch.Disable(ctx); err != nil {
			s.log.Warn("kill switch: clearing leftover rules failed", "err", err)
			return
		}
		s.log.Warn("kill switch rules were loaded but not enforced (the old unreferenced macOS anchor); cleared — turn the kill switch on again to use it")
	}
}

// SyncKillSwitch is the periodic pass (every few seconds). It re-renders the
// kill switch when what it guards or allows changed (an interface came up,
// the gateway moved, profiles changed the bypass set), re-asserts it when
// something dropped it (a VPN client or admin reloading pf.conf, `pfctl
// -d`), and reads the counters: in always mode its own, to notice it cutting
// the VPN; in on_drop mode the VPN's, to notice its traffic stalling. A no-op
// while off.
func (s *Server) SyncKillSwitch(ctx context.Context) { s.syncKillSwitch(ctx, true) }

// KickKillSwitch acts on a routing or link change at once (the daemon calls
// it on routing-socket events): in on_drop mode, the VPN's routes vanishing
// is the drop itself, and every moment it waits is traffic leaking.
func (s *Server) KickKillSwitch(ctx context.Context) { s.syncKillSwitch(ctx, false) }

func (s *Server) syncKillSwitch(ctx context.Context, periodic bool) {
	if s.killSwitch == nil {
		return
	}
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	if !s.ksWant {
		return
	}
	if s.ksMode == domain.KillSwitchOnDrop {
		s.syncOnDrop(ctx, periodic)
		return
	}
	cfg := s.killSwitchConfig(ctx)
	if cfg.Empty() {
		return // no uplink right now (e.g. Wi-Fi off): keep the last rules
	}
	lost := !s.killSwitch.Status(ctx).Effective
	if cfg.Equal(s.ksLast) && !lost {
		if periodic {
			s.watchForVPNCut(ctx)
		}
		return
	}
	if err := s.killSwitch.Enable(ctx, cfg); err != nil {
		s.log.Warn("kill switch re-sync failed", "err", err)
		return
	}
	s.ksLast, s.ksBlocked, s.ksStrikes = cfg, 0, 0
	s.log.Info("kill switch re-synced", "guarding", cfg.PhysIfaces, "bypass", len(cfg.Bypass), "reasserted", lost)
}

// syncOnDrop blocks while the main VPN is down (its catch-all route is gone:
// apps' traffic would leave in the clear) or its traffic has stalled, and
// lifts the block once it's back. Caller holds ksMu.
func (s *Server) syncOnDrop(ctx context.Context, periodic bool) {
	vpn := s.svc.MainVPN(ctx)
	s.ksWatch.track(vpn)
	if periodic && vpn != "" {
		if rx, tx, err := s.ksCounters(vpn); err == nil {
			s.ksWatch.observe(rx, tx, s.ksNow())
		}
		// Blocking for a stall while the VPN's routes are still in place:
		// apps go through the tunnel, so anything blocked is the VPN's own
		// reconnection. Let it through (the counters restart at each load).
		if s.ksEngaged && s.ksWatch.stalled && !s.ksWatch.yield {
			if n, err := s.vpnBlocked(ctx); err == nil && n > 0 {
				s.ksWatch.yield = true
				s.log.Warn("kill switch: blocking for the stalled VPN was cutting its own reconnection; lifted while its routes are in place")
			}
		}
	}
	if vpn == "" || (s.ksWatch.stalled && !s.ksWatch.yield) {
		s.engageOnDrop(ctx, vpn)
		return
	}
	if !s.ksEngaged && !s.killSwitch.Status(ctx).Loaded {
		return
	}
	if err := s.killSwitch.Standby(ctx); err != nil {
		s.log.Warn("kill switch: lifting the block failed; retrying", "err", err)
		return
	}
	s.ksEngaged, s.ksLast = false, killswitch.Config{}
	s.clearBlockFailing()
	s.audit("lifted", "the VPN is up ("+vpn+")")
	s.log.Info("kill switch: VPN back, block lifted", "vpn", vpn)
}

// clearBlockFailing drops the "couldn't block" notice once that's over.
// Caller holds ksMu.
func (s *Server) clearBlockFailing() {
	if s.ksBlockFailing {
		s.ksBlockFailing = false
		s.setKillSwitchNotice("")
	}
}

// engageOnDrop loads (or follows) the block. Caller holds ksMu.
func (s *Server) engageOnDrop(ctx context.Context, vpn string) {
	cfg := s.killSwitchConfig(ctx)
	if cfg.Empty() {
		return // no uplink: nothing can leak; keep what's loaded
	}
	if s.ksEngaged && cfg.Equal(s.ksLast) && s.killSwitch.Status(ctx).Effective {
		return
	}
	if err := s.killSwitch.Enable(ctx, cfg); err != nil {
		s.log.Warn("kill switch: blocking failed; retrying", "err", err)
		if !s.ksBlockFailing {
			s.ksBlockFailing = true
			s.setKillSwitchNotice(ksBlockFailedNotice)
			s.audit("failed", "couldn't block: "+err.Error())
		}
		return
	}
	s.clearBlockFailing()
	if !s.ksEngaged {
		why := "the VPN dropped"
		if vpn != "" {
			why = "the VPN's traffic stalled (" + vpn + ")"
		}
		s.audit("blocking", why)
		s.log.Warn("kill switch: blocking apps outside the tunnel", "why", why, "guarding", cfg.PhysIfaces)
	}
	s.ksEngaged, s.ksLast, s.ksBlocked = true, cfg, 0
}

// Stall detection: nothing came back through the VPN for stallAfter while at
// least stallTx went in. An idle machine (nothing sent) is never stalled.
const (
	stallAfter = 20 * time.Second
	stallTx    = 4 << 10
)

// vpnWatch follows the main VPN's traffic between syncs (on_drop mode).
type vpnWatch struct {
	iface   string
	primed  bool
	rx, tx  uint64    // counters at the last look
	rxAt    time.Time // when rx last grew (or the watch began)
	txSince uint64    // bytes sent since then
	stalled bool
	// silent: at the last look, traffic had gone in since the one before and
	// nothing had come back.
	silent bool
	// yield: blocking for this stall cut the VPN's own reconnection; don't
	// block for it again until traffic comes back or the VPN changes.
	yield bool
}

// track starts over when the main VPN changes (or drops and returns).
func (w *vpnWatch) track(iface string) {
	if iface != w.iface {
		*w = vpnWatch{iface: iface}
	}
}

func (w *vpnWatch) observe(rx, tx uint64, now time.Time) {
	if !w.primed || rx < w.rx || tx < w.tx { // first look, or re-created / wrapped: start over
		*w = vpnWatch{iface: w.iface, primed: true, rx: rx, tx: tx, rxAt: now}
		return
	}
	w.silent = rx == w.rx && tx > w.tx
	if rx > w.rx {
		w.rxAt, w.txSince, w.stalled, w.yield = now, 0, false, false
	} else {
		w.txSince += tx - w.tx
		w.stalled = now.Sub(w.rxAt) >= stallAfter && w.txSince >= stallTx
	}
	w.rx, w.tx = rx, tx
}

// ksStrikesToYield: consecutive syncs that must see blocked traffic while the
// main VPN is up before always mode gives way (one stray packet from an app
// bound to the physical interface shouldn't change anything).
const ksStrikesToYield = 2

// watchForVPNCut switches always mode to on_drop if, with the main VPN up,
// it keeps blocking traffic the VPN carries while the VPN goes silent — the
// VPN's own connection (e.g. after the user switched their VPN to a protocol
// whose transport runs as their account). With the VPN down, blocked traffic
// is apps that would leak: the job.
// Caller holds ksMu.
func (s *Server) watchForVPNCut(ctx context.Context) {
	n, err := s.vpnBlocked(ctx)
	if err != nil {
		return
	}
	grew := n > s.ksBlocked
	s.ksBlocked = n
	if !grew || !s.vpnSilent(ctx) { // blocked alone isn't enough: the VPN must have gone silent too
		s.ksStrikes = 0
		return
	}
	s.ksStrikes++
	if s.ksStrikes >= ksStrikesToYield {
		s.fallBackToOnDrop(ctx)
	}
}

// disableKillSwitch turns the kill switch off and records that choice (panic:
// back to the baseline). The wanted state is dropped even if removal fails,
// so the re-sync never puts it back.
func (s *Server) disableKillSwitch(ctx context.Context) error {
	if s.killSwitch == nil {
		return nil
	}
	s.ksMu.Lock()
	defer s.ksMu.Unlock()
	s.ksWant, s.ksEngaged, s.ksWatch = false, false, vpnWatch{}
	s.persistKillSwitch(false)
	s.setSetting(domain.SettingKillSwitchModeAuto, "") // back to the user's own mode
	s.ksMode = s.svc.KillSwitchMode()
	s.clearBlockFailing()
	return s.killSwitch.Disable(ctx)
}
