package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/Amirhat/riftroute/internal/killswitch"
	"github.com/Amirhat/riftroute/internal/provider/fake"
)

// The bug behind "the kill switch can't tell the VPN dropped": macOS always
// has system utuns up (iCloud, Continuity…). Counting any up utun as "a VPN
// is up", the kill switch read the apps it blocked after a real drop as the
// VPN's own connection and turned itself off — exactly when it was needed.
func TestKillSwitchHoldsWhenTheVPNDropsWithSystemUtunsUp(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, prov := newKillSwitchServer(t, ks)
	ctx := context.Background()
	prov.SetTunnelIface("utun0", "fd00::1", true) // a system utun: up, carries no default
	prov.SetTunnelIface("utun1", "fd00::2", true)
	post(t, ts.URL+"/killswitch", `{"enabled":true}`)

	prov.SetVPN(false) // the main VPN drops; apps start hitting the block
	for i, n := range []uint64{10, 50, 200, 900} {
		ks.BlockedPackets = n
		srv.SyncKillSwitch(ctx)
		if on, _ := ks.Enabled(ctx); !on {
			t.Fatalf("sync %d: the kill switch let go while the VPN was down", i)
		}
	}
	st, _ := srv.svc.State(ctx)
	if st.KillSwitchNotice != "" || st.KillSwitchMode != domain.KillSwitchAlways {
		t.Fatalf("nothing should have changed: notice=%q mode=%q", st.KillSwitchNotice, st.KillSwitchMode)
	}
}

// onDropServer is a kill switch server in on_drop mode with the main VPN's
// counters and the clock under the test's control.
type onDropRig struct {
	srv    *Server
	ks     *killswitch.Fake
	prov   *fake.Provider
	url    string
	rx, tx uint64
	now    time.Time
}

func newOnDrop(t *testing.T) *onDropRig {
	t.Helper()
	r := &onDropRig{ks: &killswitch.Fake{}, now: time.Unix(1_700_000_000, 0)}
	srv, ts, prov := newKillSwitchServer(t, r.ks)
	r.srv, r.prov, r.url = srv, prov, ts.URL
	srv.ksCounters = func(iface string) (uint64, uint64, error) {
		if iface != "utun3" {
			t.Errorf("counters read for %q, want the main VPN utun3", iface)
		}
		return r.rx, r.tx, nil
	}
	srv.ksNow = func() time.Time { return r.now }
	post(t, ts.URL+"/killswitch", `{"enabled":true,"mode":"on_drop"}`)
	return r
}

func (r *onDropRig) blocking(t *testing.T) bool {
	t.Helper()
	on, _ := r.ks.Enabled(context.Background())
	return on
}

// tick advances the clock and runs the periodic sync with the VPN passing
// (or not) traffic.
func (r *onDropRig) tick(d time.Duration, rx, tx uint64) {
	r.now = r.now.Add(d)
	r.rx += rx
	r.tx += tx
	r.srv.SyncKillSwitch(context.Background())
}

func TestOnDropStandsByWhileTheVPNWorks(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	if r.blocking(t) || !r.ks.InStandby() {
		t.Fatal("nothing may be blocked while the VPN works — only armed")
	}
	for range 10 {
		r.tick(3*time.Second, 5000, 5000)
	}
	if r.blocking(t) {
		t.Fatal("a VPN passing traffic must never be blocked")
	}
	st, _ := r.srv.svc.State(ctx)
	if !st.KillSwitch || st.KillSwitchMode != domain.KillSwitchOnDrop || st.KillSwitchBlocking {
		t.Fatalf("state: on=%v mode=%q blocking=%v", st.KillSwitch, st.KillSwitchMode, st.KillSwitchBlocking)
	}
	if v, _, _ := r.srv.store.GetSetting(domain.SettingKillSwitchMode); v != "on_drop" {
		t.Fatalf("mode not saved: %q", v)
	}
}

func TestOnDropBlocksTheMomentTheVPNDropsAndLiftsWhenBack(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	r.prov.SetVPN(false)
	r.srv.KickKillSwitch(ctx) // the routing socket saw the routes go
	if !r.blocking(t) {
		t.Fatal("the VPN's routes are gone: apps would leak — must block at once")
	}
	if got := r.ks.Last().PhysIfaces; !slices.Equal(got, []string{"en0"}) {
		t.Fatalf("guarding %v", got)
	}
	st, _ := r.srv.svc.State(ctx)
	if !st.KillSwitch || !st.KillSwitchBlocking {
		t.Fatalf("state: on=%v blocking=%v", st.KillSwitch, st.KillSwitchBlocking)
	}
	// Apps hitting the block while the VPN is gone are leaks stopped: never
	// a reason to let go.
	for _, n := range []uint64{10, 500, 4000} {
		r.ks.BlockedPackets = n
		r.tick(3*time.Second, 0, 0)
		if !r.blocking(t) {
			t.Fatal("let go while the VPN was down")
		}
	}

	r.prov.SetVPN(true)
	r.srv.KickKillSwitch(ctx)
	if r.blocking(t) || !r.ks.InStandby() {
		t.Fatal("the VPN is back: the block must lift (and stay armed)")
	}
	evs, _ := r.srv.store.ListAudit(time.Time{}, 10)
	var results []string
	for _, e := range evs {
		if e.Action == "killswitch" {
			results = append(results, e.Result)
		}
	}
	if !slices.Contains(results, "blocking") || !slices.Contains(results, "lifted") {
		t.Fatalf("History must show the block and its lifting: %v", results)
	}
}

func TestOnDropBlocksWhenTheVPNStallsAndLiftsWhenTrafficReturns(t *testing.T) {
	r := newOnDrop(t)
	r.tick(time.Second, 0, 0) // first look: baseline
	for range 6 {             // 18s: not long enough
		r.tick(3*time.Second, 0, 2000)
	}
	if r.blocking(t) {
		t.Fatal("blocked before the stall window passed")
	}
	r.tick(3*time.Second, 0, 2000) // 21s of sending with nothing back
	if !r.blocking(t) {
		t.Fatal("the VPN stalled (sending, nothing back): must block")
	}
	r.tick(3*time.Second, 1500, 2000) // replies again
	if r.blocking(t) {
		t.Fatal("traffic is back: the block must lift")
	}
}

// Saying "on" again (or switching from always mode) while blocking keeps the
// rules in force: lifting them first, even for a moment, leaks while the VPN
// is down.
func TestOnDropReenablingWhileBlockingLeavesNoGap(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	r.prov.SetVPN(false)
	r.srv.KickKillSwitch(ctx)
	standbys := r.ks.Standbys
	post(t, r.url+"/killswitch", `{"enabled":true}`)
	post(t, r.url+"/killswitch", `{"enabled":true,"mode":"on_drop"}`)
	if !r.blocking(t) || r.ks.Standbys != standbys {
		t.Fatalf("re-enabling lifted the block (blocking=%v, standbys %d→%d)", r.blocking(t), standbys, r.ks.Standbys)
	}
	post(t, r.url+"/killswitch", `{"enabled":true,"mode":"always"}`)
	post(t, r.url+"/killswitch", `{"enabled":true,"mode":"on_drop"}`)
	if !r.blocking(t) || r.ks.Standbys != standbys {
		t.Fatalf("always → on_drop with the VPN down lifted the block (blocking=%v, standbys %d→%d)", r.blocking(t), standbys, r.ks.Standbys)
	}
	r.prov.SetVPN(true)
	r.srv.KickKillSwitch(ctx)
	if r.blocking(t) {
		t.Fatal("the VPN is back: the block must lift")
	}
}

// Off and on again starts the VPN watch afresh: an old stall must not block
// a VPN that has worked fine since.
func TestOnDropTurningBackOnForgetsAnOldStall(t *testing.T) {
	r := newOnDrop(t)
	r.tick(time.Second, 0, 0)
	for range 8 {
		r.tick(3*time.Second, 0, 2000)
	}
	if !r.blocking(t) {
		t.Fatal("setup: the VPN stalled, must block")
	}
	post(t, r.url+"/killswitch", `{"enabled":false}`)
	r.now = r.now.Add(time.Hour)
	r.rx += 1 << 20 // an hour of normal traffic
	post(t, r.url+"/killswitch", `{"enabled":true}`)
	if r.blocking(t) {
		t.Fatal("blocked a working VPN over a stall from before it was turned off")
	}
	evs, _ := r.srv.store.ListAudit(time.Time{}, 20)
	stalls := 0
	for _, e := range evs {
		if e.Action == "killswitch" && e.Result == "blocking" {
			stalls++
		}
	}
	if stalls != 1 {
		t.Fatalf("History has %d blocking entries, want the one real stall", stalls)
	}
}

// A block that fails to load must say so: State would otherwise report the
// kill switch as only watching while apps leak.
func TestOnDropSaysSoWhenItCannotBlock(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	r.ks.EnableErr = errors.New("pfctl: DIOCADDRULE: Invalid argument")
	r.prov.SetVPN(false)
	r.srv.KickKillSwitch(ctx)
	r.srv.SyncKillSwitch(ctx)
	st, _ := r.srv.svc.State(ctx)
	if st.KillSwitchBlocking || !strings.Contains(st.KillSwitchNotice, "couldn't block") {
		t.Fatalf("failing to block hidden: blocking=%v notice=%q", st.KillSwitchBlocking, st.KillSwitchNotice)
	}
	r.ks.EnableErr = nil
	r.srv.SyncKillSwitch(ctx) // the retry succeeds
	st, _ = r.srv.svc.State(ctx)
	if !st.KillSwitchBlocking || st.KillSwitchNotice != "" {
		t.Fatalf("after the retry: blocking=%v notice=%q", st.KillSwitchBlocking, st.KillSwitchNotice)
	}
}

// On an IPv6-only network (NAT64) a VPN carrying only IPv4 still sends its
// own connection over IPv6: blocked IPv6 there is the VPN's, so a stall
// block must give way to its reconnection.
func TestOnDropYieldsToAnIPv6TransportOnAnIPv6OnlyNetwork(t *testing.T) {
	r := newOnDrop(t)
	r.prov.ClearPhysGateway(domain.FamilyV4)
	r.tick(time.Second, 0, 0)
	for range 8 {
		r.tick(3*time.Second, 0, 2000)
	}
	if !r.blocking(t) {
		t.Fatal("setup: the VPN stalled, must block")
	}
	r.ks.BlockedV6 = 40 // its handshakes over IPv6 hit the block
	r.tick(3*time.Second, 0, 2000)
	r.tick(3*time.Second, 0, 2000)
	if r.blocking(t) {
		t.Fatal("a stall block kept cutting the VPN's own IPv6 reconnection")
	}
}

func TestOnDropIdleVPNIsNotAStall(t *testing.T) {
	r := newOnDrop(t)
	for range 40 { // two minutes of nothing in, nothing out
		r.tick(3*time.Second, 0, 0)
	}
	if r.blocking(t) {
		t.Fatal("an idle VPN is not a dead one")
	}
	for range 40 { // a trickle out, under the threshold
		r.tick(3*time.Second, 0, 50)
	}
	if r.blocking(t) {
		t.Fatal("a few keepalives without replies are not a stall")
	}
}

// Blocking for a stall while the VPN's routes are still in place: apps go
// through the tunnel, so anything the block catches is the VPN's own
// reconnection (a user-level transport). Let it through rather than lock it
// out — until it recovers; a real drop still blocks.
func TestOnDropYieldsWhenAStallBlockCutsTheVPNsReconnection(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	r.tick(time.Second, 0, 0)
	for range 8 {
		r.tick(3*time.Second, 0, 2000)
	}
	if !r.blocking(t) {
		t.Fatal("setup: should block for the stall")
	}
	r.ks.BlockedPackets = 12 // the VPN's handshakes hit the block
	r.tick(3*time.Second, 0, 2000)
	if r.blocking(t) {
		t.Fatal("the block was cutting the VPN's own reconnection: must lift")
	}
	for range 5 {
		r.tick(3*time.Second, 0, 2000)
		if r.blocking(t) {
			t.Fatal("must not block again for the same stall")
		}
	}
	r.tick(3*time.Second, 900, 100) // it recovered
	for range 8 {
		r.tick(3*time.Second, 0, 2000) // and stalls again
	}
	if !r.blocking(t) {
		t.Fatal("a new stall after recovery must block again")
	}
	r.prov.SetVPN(false)
	r.ks.BlockedPackets = 50
	r.srv.KickKillSwitch(ctx)
	r.tick(3*time.Second, 0, 0)
	if !r.blocking(t) {
		t.Fatal("the VPN is gone: never yield")
	}
}

func TestOnDropRestoredOnStartup(t *testing.T) {
	ctx := context.Background()
	for _, vpnUp := range []bool{false, true} {
		r := newOnDrop(t)
		_ = r.ks.Disable(ctx) // a reboot: nothing loaded
		r.prov.SetVPN(vpnUp)
		r.srv.ksMode, r.srv.ksWant = domain.KillSwitchAlways, false // a fresh daemon
		r.srv.InitKillSwitch(ctx)
		if got := r.blocking(t); got == vpnUp {
			t.Fatalf("vpn up=%v: blocking=%v after startup", vpnUp, got)
		}
		if st, _ := r.srv.svc.State(ctx); !st.KillSwitch || st.KillSwitchMode != domain.KillSwitchOnDrop {
			t.Fatalf("vpn up=%v: not restored as on/on_drop: %+v", vpnUp, st.KillSwitchMode)
		}
	}
}

func TestKillSwitchModeSwitchesWhileOn(t *testing.T) {
	r := newOnDrop(t)
	post(t, r.url+"/killswitch", `{"enabled":true,"mode":"always"}`)
	if !r.blocking(t) {
		t.Fatal("always mode must load the block with the VPN up")
	}
	post(t, r.url+"/killswitch", `{"enabled":true,"mode":"on_drop"}`)
	if r.blocking(t) || !r.ks.InStandby() {
		t.Fatal("back to on_drop with the VPN up: the block must lift")
	}
	// Off, then a mode alone: saved, nothing turned on.
	post(t, r.url+"/killswitch", `{"enabled":false}`)
	post(t, r.url+"/killswitch", `{"enabled":false,"mode":"always"}`)
	st, _ := r.srv.svc.State(context.Background())
	if st.KillSwitch || r.blocking(t) || st.KillSwitchMode != domain.KillSwitchAlways {
		t.Fatalf("on=%v blocking=%v mode=%q", st.KillSwitch, r.blocking(t), st.KillSwitchMode)
	}
}

func TestKillSwitchRejectsAnUnknownMode(t *testing.T) {
	ks := &killswitch.Fake{}
	srv, ts, _ := newKillSwitchServer(t, ks)
	for _, body := range []string{`{"enabled":true,"mode":"sometimes"}`, `{"enabled":true,"mode":"ON_DROP"}`} {
		if code := postStatus(t, ts.URL+"/killswitch", body); code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400", body, code)
		}
	}
	if on, _ := ks.Enabled(context.Background()); on || ks.InStandby() {
		t.Fatal("a rejected request must change nothing")
	}
	if v, _, _ := srv.store.GetSetting(domain.SettingKillSwitchMode); v != "" {
		t.Fatalf("a rejected mode must not be saved: %q", v)
	}
}

func TestPanicTurnsAnOnDropKillSwitchOff(t *testing.T) {
	r := newOnDrop(t)
	ctx := context.Background()
	r.prov.SetVPN(false)
	r.srv.KickKillSwitch(ctx)
	if !r.blocking(t) {
		t.Fatal("setup: blocking")
	}
	post(t, r.url+"/panic", ``)
	r.srv.SyncKillSwitch(ctx)
	r.srv.KickKillSwitch(ctx)
	if r.blocking(t) || r.ks.InStandby() {
		t.Fatal("panic must turn it off entirely, and it must stay off")
	}
	if st, _ := r.srv.svc.State(ctx); st.KillSwitch {
		t.Fatal("state still says on")
	}
}

func TestVPNWatch(t *testing.T) {
	t0 := time.Unix(0, 0)
	var w vpnWatch
	w.track("utun4")
	w.observe(100, 100, t0)
	w.observe(100, 100+stallTx, t0.Add(stallAfter-time.Second))
	if w.stalled {
		t.Fatal("stalled before stallAfter")
	}
	w.observe(100, 100+stallTx, t0.Add(stallAfter))
	if !w.stalled {
		t.Fatal("sent stallTx with nothing back for stallAfter: stalled")
	}
	w.observe(5, 5, t0.Add(stallAfter+time.Second)) // counters went backwards: interface re-created
	if w.stalled || !w.primed {
		t.Fatal("a re-created interface starts over")
	}
	w.stalled, w.yield = true, true
	w.track("utun5") // another VPN (or the same one back)
	if w.stalled || w.yield || w.primed {
		t.Fatal("a new VPN starts over")
	}
}
