package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amirhat/riftroute/internal/core"
	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/Amirhat/riftroute/internal/killswitch"
	"github.com/Amirhat/riftroute/internal/provider/fake"
	"github.com/Amirhat/riftroute/internal/safety"
	"github.com/Amirhat/riftroute/internal/store"
)

func newKillSwitchServer(t *testing.T, ks killswitch.Manager) (*Server, *httptest.Server, *fake.Provider) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	prov := fake.New()
	svc := core.New(prov, st, "test")
	proto := safety.NewProtocol(prov, st, safety.RealClock{},
		func() safety.Prober { return safety.NewFakeProber() }, "fake", nil)
	srv := NewServer(svc, st, proto, uint32(0), "test", nil)
	srv.SetKillSwitch(ks)
	var tx uint64 // the main VPN by default: sending, nothing coming back (tests needing otherwise replace it)
	srv.ksCounters = func(string) (uint64, uint64, error) { tx += 1500; return 0, tx, nil }
	old := ksCheckDelay
	ksCheckDelay = 0
	t.Cleanup(func() { ksCheckDelay = old })
	h := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerInfo{uid: 0})))
	}))
	t.Cleanup(ts.Close)
	return srv, ts, prov
}

func post(t *testing.T, url, body string) {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s: status %d", url, resp.StatusCode)
	}
}

// Tunnels are never guarded, so a VPN dropping and coming back (on any
// interface) needs no re-render at all — only the physical side matters.
func TestKillSwitchIgnoresTunnelChurn(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, prov := newKillSwitchServer(t, ks)
	ctx := context.Background()

	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	if got := ks.Last().PhysIfaces; !slices.Equal(got, []string{"en0"}) || ks.Enables != 1 {
		t.Fatalf("enable: guarding %v, enables=%d", got, ks.Enables)
	}
	prov.SetVPN(false)
	srv.SyncKillSwitch(ctx)
	prov.SetVPN(true)
	srv.SyncKillSwitch(ctx)
	if ks.Enables != 1 {
		t.Fatalf("tunnel churn reloaded the rules %d times", ks.Enables-1)
	}

	post(t, ts.URL+"/killswitch", `{"enabled":false}`)
	srv.SyncKillSwitch(ctx)
	if on, _ := ks.Enabled(ctx); on {
		t.Fatal("a kill switch turned off must stay off")
	}
}

// Panic = back to the baseline: the kill switch goes off too, and stays off.
func TestPanicTurnsKillSwitchOff(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, _ := newKillSwitchServer(t, ks)
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	post(t, ts.URL+"/panic", ``)
	if on, _ := ks.Enabled(context.Background()); on {
		t.Fatal("panic left the kill switch on")
	}
	if v, _, _ := srv.store.GetSetting(killSwitchKey); v != "false" {
		t.Fatalf("panic must record the kill switch as off (restart would restore it), got %q", v)
	}
	srv.SyncKillSwitch(context.Background())
	if on, _ := ks.Enabled(context.Background()); on {
		t.Fatal("re-sync turned the kill switch back on after panic")
	}
}

// loadedNotEnforced is the pre-fix macOS state: rules in an anchor pf.conf
// never referenced, and no saved choice.
type loadedNotEnforced struct {
	killswitch.Fake
	disabled bool
}

func (l *loadedNotEnforced) Status(context.Context) killswitch.Status {
	return killswitch.Status{Loaded: !l.disabled, Effective: false}
}

func (l *loadedNotEnforced) Disable(ctx context.Context) error {
	l.disabled = true
	return l.Fake.Disable(ctx)
}

func TestInitKillSwitch(t *testing.T) {
	ctx := context.Background()

	// No saved choice + leftover rules → cleared, not suddenly enforced.
	legacy := &loadedNotEnforced{}
	srv, _, _ := newKillSwitchServer(t, legacy)
	srv.InitKillSwitch(ctx)
	if !legacy.disabled || legacy.Enables != 0 {
		t.Fatalf("leftover rules: disabled=%v enables=%d", legacy.disabled, legacy.Enables)
	}
	srv.SyncKillSwitch(ctx)
	if legacy.Enables != 0 {
		t.Fatal("cleared kill switch must not be re-synced on")
	}

	// In force without a saved choice (Linux before this version: the nft
	// table was enforced but never persisted) → kept on, not cleared.
	legacyLinux := &killswitch.Fake{}
	_ = legacyLinux.Enable(ctx, killswitch.Config{PhysIfaces: []string{"eth0"}})
	srv3, _, _ := newKillSwitchServer(t, legacyLinux)
	srv3.InitKillSwitch(ctx)
	if on, _ := legacyLinux.Enabled(ctx); !on {
		t.Fatal("an enforced kill switch must survive the upgrade")
	}
	if v, _, _ := srv3.store.GetSetting(killSwitchKey); v != "true" {
		t.Fatalf("its choice must now be saved, got %q", v)
	}

	// Saved "on" (e.g. after a reboot emptied the kernel rules) → restored,
	// even though nothing is loaded — apps start before the VPN connects.
	fresh := &killswitch.Fake{}
	srv2, ts2, _ := newKillSwitchServer(t, fresh)
	post(t, ts2.URL+"/killswitch", `{"enabled":true}`)
	_ = fresh.Disable(ctx) // simulate the reboot wiping the kernel rules
	srv2.InitKillSwitch(ctx)
	if on, _ := fresh.Enabled(ctx); !on {
		t.Fatal("a kill switch the user turned on must come back after a restart/reboot")
	}
}

// Exclude-mode routes send chosen destinations around the VPN on purpose;
// the kill switch must let them through (or split tunneling breaks), and
// follow the set as profiles change.
func TestKillSwitchAllowsExcludeRoutes(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, _ := newKillSwitchServer(t, ks)
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	if len(ks.Last().Bypass) != 0 {
		t.Fatalf("no exclude routes yet, bypass=%v", ks.Last().Bypass)
	}
	mr := domain.ManagedRoute{Route: domain.Route{DstCIDR: "185.10.75.0/24", Gateway: "192.168.1.1", Iface: "en0", Family: domain.FamilyV4, Owner: domain.OwnerRiftRoute}, ProfileID: "p1"}
	if err := srv.store.AddOwned(mr); err != nil {
		t.Fatal(err)
	}
	srv.SyncKillSwitch(context.Background())
	if !slices.Contains(ks.Last().Bypass, "185.10.75.0/24") {
		t.Fatalf("exclude route not allowed through the kill switch: %v", ks.Last().Bypass)
	}
}

func postStatus(t *testing.T, url, body string) int {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Seen live: Windscribe in WireGuard mode sends its tunnel from the user's
// account, so the user-scoped block cut the VPN and with it everything.
// Turning it on while that happens must never leave it cutting — nor leave
// the user unguarded: it watches the VPN instead (on_drop) and says why.
func TestKillSwitchFallsBackToOnDropRatherThanCutAConnectedVPN(t *testing.T) {
	ks := &killswitch.Fake{BlockAfterEnable: 979} // the VPN's own packets hit the block
	srv, ts, _ := newKillSwitchServer(t, ks)
	ctx := context.Background()
	if code := postStatus(t, ts.URL+"/killswitch", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("status %d, want 200", code)
	}
	if on, _ := ks.Enabled(ctx); on || !ks.InStandby() {
		t.Fatalf("the block must be lifted (blocking=%v standby=%v)", on, ks.InStandby())
	}
	st, _ := srv.svc.State(ctx)
	if !st.KillSwitch || st.KillSwitchMode != domain.KillSwitchOnDrop || st.KillSwitchBlocking {
		t.Fatalf("want on, on_drop, not blocking; got on=%v mode=%q blocking=%v", st.KillSwitch, st.KillSwitchMode, st.KillSwitchBlocking)
	}
	if !strings.Contains(st.KillSwitchNotice, "only when the VPN drops") {
		t.Fatalf("notice = %q", st.KillSwitchNotice)
	}
	if v, _, _ := srv.store.GetSetting(killSwitchKey); v != "true" {
		t.Fatal("it is still on, and must say so after a restart")
	}
	// The fallback is the daemon's, not the user's: their mode is untouched,
	// so turning it on again tries blocking all the time again.
	if v, _, _ := srv.store.GetSetting(domain.SettingKillSwitchMode); v == string(domain.KillSwitchOnDrop) {
		t.Fatal("an automatic fallback must never be saved as the user's mode")
	}
	ks.BlockAfterEnable = 0 // the user switched their VPN to IKEv2: nothing of theirs hits the block
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	st, _ = srv.svc.State(ctx)
	if on, _ := ks.Enabled(ctx); !on || st.KillSwitchMode != domain.KillSwitchAlways || st.KillSwitchNotice != "" {
		t.Fatalf("turning it on again must go back to always: blocking=%v mode=%q notice=%q", on, st.KillSwitchMode, st.KillSwitchNotice)
	}
}

// Blocked packets alone never mean "the VPN's own connection": any app can
// bind a socket to Wi-Fi (curl --interface en0, WebRTC), and a VPN that
// reconnected between looks has fresh counters. Always mode must keep
// blocking unless the VPN itself went silent.
func TestKillSwitchKeepsBlockingWhileTheVPNWorks(t *testing.T) {
	for _, c := range []struct {
		name     string
		counters func(n uint64) (rx, tx uint64)
	}{
		{"replies keep arriving", func(n uint64) (uint64, uint64) { return n * 900, n * 1200 }},
		{"the VPN reconnects between looks", func(n uint64) (uint64, uint64) { return 10 - n%2, 20 - n%2 }},
		{"idle VPN", func(uint64) (uint64, uint64) { return 500, 500 }},
	} {
		ks := &killswitch.Fake{BlockAfterEnable: 7} // an app bound to en0, refused
		srv, ts, _ := newKillSwitchServer(t, ks)
		ctx := context.Background()
		var n uint64
		srv.ksCounters = func(string) (uint64, uint64, error) { n++; rx, tx := c.counters(n); return rx, tx, nil }
		post(t, ts.URL+"/killswitch", `{"enabled":true}`)
		for i := range 6 {
			ks.BlockedPackets += 25
			srv.SyncKillSwitch(ctx)
			if on, _ := ks.Enabled(ctx); !on {
				t.Fatalf("%s, sync %d: gave way while the VPN wasn't cut", c.name, i)
			}
		}
		if st, _ := srv.svc.State(ctx); st.KillSwitchMode != domain.KillSwitchAlways || st.KillSwitchNotice != "" {
			t.Fatalf("%s: mode=%q notice=%q", c.name, st.KillSwitchMode, st.KillSwitchNotice)
		}
	}
}

// Panic ends an automatic fallback too: off shows the user's own mode, and
// the next "on" uses it.
func TestPanicEndsAnAutomaticFallback(t *testing.T) {
	ks := &killswitch.Fake{BlockAfterEnable: 979}
	srv, ts, _ := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	if err := srv.disableKillSwitch(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := srv.svc.State(ctx); st.KillSwitch || st.KillSwitchMode != domain.KillSwitchAlways {
		t.Fatalf("after panic: on=%v mode=%q, want off and the user's always", st.KillSwitch, st.KillSwitchMode)
	}
}

// A fallback to on_drop lasts until a restart: the daemon tries blocking all
// the time again, so one misjudgement never weakens it for good.
func TestKillSwitchRestartEndsAnAutomaticFallback(t *testing.T) {
	ks := &killswitch.Fake{BlockAfterEnable: 979}
	srv, ts, _ := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	if st, _ := srv.svc.State(ctx); st.KillSwitchMode != domain.KillSwitchOnDrop {
		t.Fatalf("setup: want the fallback, mode %q", st.KillSwitchMode)
	}
	ks.BlockAfterEnable = 0
	srv.ksMode, srv.ksWant = "", false // a fresh daemon
	srv.InitKillSwitch(ctx)
	st, _ := srv.svc.State(ctx)
	if on, _ := ks.Enabled(ctx); !on || st.KillSwitchMode != domain.KillSwitchAlways {
		t.Fatalf("after a restart: blocking=%v mode=%q, want always and blocking", on, st.KillSwitchMode)
	}
	if v, _, _ := srv.store.GetSetting(domain.SettingKillSwitchModeAuto); v != "" {
		t.Fatalf("auto fallback survived a restart: %q", v)
	}
}

// On a dual-stack network with a VPN that carries only IPv4 (and its own
// firewall off), apps' IPv6 leaves through en0: always mode blocks it. That
// is the kill switch doing its job — never "the VPN's own connection" — or
// it would fall back and let IPv6 leak.
func TestKillSwitchIPv6LeaksNeverCountAsTheVPNsOwn(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, prov := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	for i, n := range []uint64{30, 200, 900, 4000} {
		ks.BlockedV6 = n
		srv.SyncKillSwitch(ctx)
		if on, _ := ks.Enabled(ctx); !on {
			t.Fatalf("sync %d: gave way over blocked IPv6 the VPN doesn't carry", i)
		}
	}
	if st, _ := srv.svc.State(ctx); st.KillSwitchMode != domain.KillSwitchAlways {
		t.Fatalf("mode = %q", st.KillSwitchMode)
	}
	// Once the VPN carries IPv6 too, apps' IPv6 goes through it: IPv6 blocked
	// on en0 is then the VPN's own.
	prov.AddSystemRoute(domain.Route{DstCIDR: "::/0", Iface: "utun3", Family: domain.FamilyV6, Owner: domain.OwnerVPN})
	for _, n := range []uint64{5000, 6000} {
		ks.BlockedV6 = n
		srv.SyncKillSwitch(ctx)
	}
	if st, _ := srv.svc.State(ctx); st.KillSwitchMode != domain.KillSwitchOnDrop {
		t.Fatalf("IPv6 blocked inside what the VPN carries: want on_drop, got %q", st.KillSwitchMode)
	}
}

// Always mode wanted but not in force (no network at boot yet, or another
// firewall reloaded pf.conf): still on — the user's choice — so the app's
// mode chooser, which sends the current on/off, can't turn it off.
func TestKillSwitchStaysOnWhileItsRulesAreBeingPutBack(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, _ := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	_ = ks.Disable(ctx) // e.g. a VPN client reloading pf.conf without the hook
	st, _ := srv.svc.State(ctx)
	if !st.KillSwitch || st.KillSwitchBlocking {
		t.Fatalf("want on, not blocking right now; got on=%v blocking=%v", st.KillSwitch, st.KillSwitchBlocking)
	}
	srv.SyncKillSwitch(ctx) // the re-sync puts it back
	if on, _ := ks.Enabled(ctx); !on {
		t.Fatal("the re-sync must re-assert it")
	}
}

func TestKillSwitchStaysOnWhenTheVPNIsUnaffected(t *testing.T) {
	ks := &killswitch.Fake{} // root/kernel VPN: nothing of the user's hits the block
	_, ts, _ := newKillSwitchServer(t, ks)
	if code := postStatus(t, ts.URL+"/killswitch", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("status %d, want 200", code)
	}
	if on, _ := ks.Enabled(context.Background()); !on {
		t.Fatal("kill switch should be on")
	}
}

// Later on (the user switched their VPN's protocol), sustained blocking while
// the VPN is up makes always mode give way to on_drop — and say why.
func TestKillSwitchGivesWayWhenItStartsCuttingTheVPN(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, _ := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)

	ks.BlockedPackets = 5
	srv.SyncKillSwitch(ctx) // strike 1
	if on, _ := ks.Enabled(ctx); !on {
		t.Fatal("one strike must not lift it")
	}
	ks.BlockedPackets = 40
	srv.SyncKillSwitch(ctx) // strike 2
	if on, _ := ks.Enabled(ctx); on {
		t.Fatal("sustained blocking with the VPN up must lift the block")
	}
	st, err := srv.svc.State(ctx)
	if err != nil || !strings.Contains(st.KillSwitchNotice, "Your VPN's own connection") {
		t.Fatalf("notice = %q (err %v)", st.KillSwitchNotice, err)
	}
	if !st.KillSwitch || st.KillSwitchMode != domain.KillSwitchOnDrop {
		t.Fatalf("it must stay on, watching the VPN: on=%v mode=%q", st.KillSwitch, st.KillSwitchMode)
	}
	evs, _ := srv.store.ListAudit(time.Time{}, 10)
	if len(evs) == 0 || evs[0].Action != "killswitch" {
		t.Fatalf("give-way not in History: %+v", evs)
	}
	if v, _, _ := srv.store.GetSetting(domain.SettingKillSwitchMode); v == string(domain.KillSwitchOnDrop) {
		t.Fatal("an automatic fallback must never be saved as the user's mode")
	}
	// An explicit choice clears the notice.
	post(t, ts.URL+"/killswitch", `{"enabled":false}`)
	if st, _ := srv.svc.State(ctx); st.KillSwitchNotice != "" {
		t.Fatalf("notice not cleared: %q", st.KillSwitchNotice)
	}
}

// With no tunnel up, blocking IS the job (apps would leak) — never give way.
func TestKillSwitchHoldsWhenNoTunnelIsUp(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, prov := newKillSwitchServer(t, ks)
	ctx := context.Background()
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)
	prov.SetVPN(false)
	for i, n := range []uint64{10, 50, 200} {
		ks.BlockedPackets = n
		srv.SyncKillSwitch(ctx)
		if on, _ := ks.Enabled(ctx); !on {
			t.Fatalf("sync %d: turned off although no tunnel is up", i)
		}
	}
}
