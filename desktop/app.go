package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/Amirhat/riftroute/internal/apiclient"
	"github.com/Amirhat/riftroute/internal/buildinfo"
	"github.com/Amirhat/riftroute/internal/domain"
	"github.com/Amirhat/riftroute/internal/platform"
	"github.com/Amirhat/riftroute/internal/safety"
	"github.com/Amirhat/riftroute/internal/sysinfo"
	"github.com/Amirhat/riftroute/internal/telemetry"
	"github.com/Amirhat/riftroute/internal/update"
)

// App is the Wails-bound backend. Its exported methods become typed TypeScript
// bindings the React frontend calls; all of them proxy to riftrouted via the
// shared apiclient.
type App struct {
	ctx          context.Context
	client       *apiclient.Client
	cancelEvents context.CancelFunc
	appUpd       *appUpdates
	// changes are the progress ids of this app's changes in flight
	// (changeCall): their steps are forwarded to React as rr:apply-progress.
	changes sync.Map
}

// NewApp constructs the App.
func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	// Resolve the socket per dial, not once: the daemon may be down now (so only
	// the per-user fallback resolves) and come up later on the system socket.
	a.client = apiclient.NewResolving(platform.ClientSocket)
	a.initAppUpdates()

	ec, cancel := context.WithCancel(ctx)
	a.cancelEvents = cancel
	go a.streamEvents(ec)
}

func (a *App) shutdown(_ context.Context) {
	if a.cancelEvents != nil {
		a.cancelEvents()
	}
}

func (a *App) onSecondInstance(_ options.SecondInstanceData) {
	// Focus the existing window instead of launching a second instance.
	wruntime.WindowUnminimise(a.ctx)
	wruntime.WindowShow(a.ctx)
}

// emit re-emits to the React layer as a Wails runtime event.
func (a *App) emit(event string, data ...interface{}) {
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, event, data...)
	}
}

// streamEvents holds the daemon's SSE stream and re-emits state/events to React,
// reconnecting with a short backoff if the daemon restarts or isn't up yet.
func (a *App) streamEvents(ctx context.Context) {
	for ctx.Err() == nil {
		err := a.client.Events(ctx, func(ev domain.Event) {
			a.emit("rr:connection", map[string]any{"reachable": true})
			if ev.Type == domain.EventApplyProgress {
				var p domain.ApplyProgress
				if json.Unmarshal(ev.Data, &p) == nil {
					if _, ours := a.changes.Load(p.ID); ours {
						a.emit("rr:apply-progress", p)
					}
				}
				return
			}
			if ev.Type == domain.EventState {
				var st domain.State
				if json.Unmarshal(ev.Data, &st) == nil {
					a.emit("rr:state", st)
					a.considerAppUpdate(st.Update)
				}
				return
			}
			a.emit("rr:event", ev)
		})
		if ctx.Err() != nil {
			return
		}
		_ = err
		a.emit("rr:connection", map[string]any{"reachable": false})
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *App) call() (context.Context, context.CancelFunc) {
	return context.WithTimeout(a.ctx, 10*time.Second)
}

// changeTimeout bounds a call that makes a change: it may wait for another
// change to finish, look up the profiles' domains and change many routes —
// the app shows each step meanwhile (rr:apply-progress), so waiting is
// visible rather than cut off at a read's 10 s.
const changeTimeout = 2 * time.Minute

var changeSeq atomic.Uint64

// changeCall is call for a change: the daemon reports its steps under a
// fresh progress id, which the event stream forwards to React while the
// call runs, between a "started" and a "finished" of the app's own — so the
// app shows one progress panel for every change, wherever it was made.
func (a *App) changeCall() (context.Context, context.CancelFunc) { return a.progressCall(false) }

// previewCall is changeCall for a dry run: it works the change out (looking
// the domains up too) without making it, and the panel says so.
func (a *App) previewCall() (context.Context, context.CancelFunc) { return a.progressCall(true) }

func (a *App) progressCall(preview bool) (context.Context, context.CancelFunc) {
	id := fmt.Sprintf("app-%d-%d", os.Getpid(), changeSeq.Add(1))
	a.changes.Store(id, true)
	a.emit("rr:apply-progress", map[string]any{"id": id, "step": "started", "preview": preview})
	ctx, cancel := context.WithTimeout(a.ctx, changeTimeout)
	return apiclient.WithProgress(ctx, id), func() {
		cancel()
		a.changes.Delete(id)
		a.emit("rr:apply-progress", map[string]any{"id": id, "step": "finished"})
	}
}

// --- bound read methods (typed bindings for React) ---

// GetState returns the aggregate daemon state.
func (a *App) GetState() (domain.State, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.State(ctx)
}

// GetRoutes returns the routing table, optionally filtered by family/owner
// (empty strings mean "all").
func (a *App) GetRoutes(family string, owner string) ([]domain.Route, error) {
	ctx, cancel := a.call()
	defer cancel()
	rs, err := a.client.Routes(ctx, domain.Family(family), domain.Owner(owner))
	if err != nil {
		return nil, err
	}
	if rs == nil {
		rs = []domain.Route{}
	}
	return rs, nil
}

// RouteOp deletes or edits a single external route (one no profile manages)
// through the plan-level Apply Protocol; interactive, so the returned pending
// tx feeds commit-confirm. newRoute is ignored for action "delete".
func (a *App) RouteOp(action string, route domain.Route, newRoute domain.Route) (apiclient.ConfigResult, error) {
	ctx, cancel := a.changeCall()
	defer cancel()
	var np *domain.Route
	if action == "replace" {
		np = &newRoute
	}
	return a.client.RouteOp(ctx, action, route, np)
}

// GetRules returns policy rules — Linux `ip rule` entries or macOS PF
// route-to anchor rules (both families).
func (a *App) GetRules() ([]domain.PolicyRule, error) {
	ctx, cancel := a.call()
	defer cancel()
	rules, err := a.client.Rules(ctx, "")
	if err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []domain.PolicyRule{}
	}
	return rules, nil
}

// GetSystemUsers lists local accounts for the per-app picker (macOS PF
// matches by socket owner).
func (a *App) GetSystemUsers() ([]sysinfo.User, error) {
	ctx, cancel := a.call()
	defer cancel()
	us, err := a.client.SystemUsers(ctx)
	if err != nil {
		return nil, err
	}
	if us == nil {
		us = []sysinfo.User{}
	}
	return us, nil
}

// GetSystemApps lists per-app routing targets (Linux cgroup units).
func (a *App) GetSystemApps() ([]sysinfo.App, error) {
	ctx, cancel := a.call()
	defer cancel()
	as, err := a.client.SystemApps(ctx)
	if err != nil {
		return nil, err
	}
	if as == nil {
		as = []sysinfo.App{}
	}
	return as, nil
}

// GetInterfaces returns the interface list.
func (a *App) GetInterfaces() ([]domain.Iface, error) {
	ctx, cancel := a.call()
	defer cancel()
	ifs, err := a.client.Interfaces(ctx)
	if err != nil {
		return nil, err
	}
	if ifs == nil {
		ifs = []domain.Iface{}
	}
	return ifs, nil
}

// Explain answers "where does traffic to target go?".
func (a *App) Explain(target string) (domain.RouteExplain, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Explain(ctx, target)
}

// GetProfiles returns stored profiles.
func (a *App) GetProfiles() ([]domain.Profile, error) {
	ctx, cancel := a.call()
	defer cancel()
	ps, err := a.client.Profiles(ctx)
	if err != nil {
		return nil, err
	}
	if ps == nil {
		ps = []domain.Profile{}
	}
	return ps, nil
}

// GetAudit returns recent audit events.
func (a *App) GetAudit() ([]domain.AuditEvent, error) {
	ctx, cancel := a.call()
	defer cancel()
	evs, err := a.client.Audit(ctx, time.Time{})
	if err != nil {
		return nil, err
	}
	if evs == nil {
		evs = []domain.AuditEvent{}
	}
	return evs, nil
}

// --- bound mutation methods (typed bindings for React) ---

// PlanPreview returns the dry-run plan for the current enabled profiles.
func (a *App) PlanPreview() (domain.Plan, error) {
	ctx, cancel := a.call()
	defer cancel()
	plan, _, err := a.client.Plan(ctx)
	return plan, err
}

// Apply reconciles to the enabled profiles. yes = non-interactive (skip manual
// confirm; the guard still runs). confirmTimeoutSec is the daemon's auto-revert
// backstop for interactive applies.
func (a *App) Apply(yes bool, confirmTimeoutSec int) (safety.Result, error) {
	ctx, cancel := a.changeCall()
	defer cancel()
	return a.client.Apply(ctx, apiclient.ApplyOptions{Yes: yes, ConfirmTimeoutSec: confirmTimeoutSec})
}

// Confirm keeps a pending interactive change.
func (a *App) Confirm(txID string) (domain.TxResult, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Confirm(ctx, txID)
}

// Rollback reverts a pending change immediately.
func (a *App) Rollback(txID string) (domain.TxResult, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Rollback(ctx, txID)
}

// PanicFlush removes all managed routes and restores baseline (idempotent).
func (a *App) PanicFlush() error {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Panic(ctx)
}

// SetProfileEnabled stages a profile's desired enabled flag WITHOUT applying, so
// the UI can preview and apply with commit-confirm (spec §8.2). Reconcile is
// driven separately by Apply.
func (a *App) SetProfileEnabled(name string, enable bool) (safety.Result, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetProfileEnabled(ctx, name, enable, false)
}

// SaveProfile upserts a profile assembled by the visual builder and reconciles.
// dryRun returns the plan preview without persisting; otherwise it persists then
// applies interactively (the UI runs the commit-confirm on the returned tx).
// Validation errors come back in the result's Issues, not as a thrown error.
func (a *App) SaveProfile(p domain.Profile, dryRun bool) (apiclient.ConfigResult, error) {
	ctx, cancel := a.progressCall(dryRun) // a dry run looks the domains up too
	defer cancel()
	res, err := a.client.SaveProfile(ctx, p, dryRun, false)
	if err != nil && len(res.Issues) > 0 {
		return res, nil // 400-with-issues is a UI-renderable result, not a transport error
	}
	return res, err
}

// DeleteProfile removes a profile by name and reconciles (interactive apply →
// commit-confirm on the returned tx).
func (a *App) DeleteProfile(name string) (apiclient.ConfigResult, error) {
	ctx, cancel := a.changeCall()
	defer cancel()
	return a.client.DeleteProfile(ctx, name, false)
}

// GetFlows returns live connections correlated to the route that carries them
// (the flow monitor — spec §7.4).
func (a *App) GetFlows() ([]domain.Flow, error) {
	ctx, cancel := a.call()
	defer cancel()
	fl, err := a.client.Flows(ctx)
	if err != nil {
		return nil, err
	}
	if fl == nil {
		fl = []domain.Flow{}
	}
	return fl, nil
}

// GetLists returns the reusable lists with cache metadata.
func (a *App) GetLists() ([]domain.List, error) {
	ctx, cancel := a.call()
	defer cancel()
	ls, err := a.client.Lists(ctx)
	if err != nil {
		return nil, err
	}
	if ls == nil {
		ls = []domain.List{}
	}
	return ls, nil
}

// SaveList upserts a reusable list (visual lists manager). Staging only — the
// change surfaces as drift and routes move on the next guarded Apply.
func (a *App) SaveList(l domain.List) (domain.List, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SaveList(ctx, l)
}

// DeleteList removes a list (refused while a profile still references it).
func (a *App) DeleteList(name string) error {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.DeleteList(ctx, name)
}

// RefreshList re-fetches a remote list's entries now.
func (a *App) RefreshList(name string) (domain.List, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.RefreshList(ctx, name)
}

// GetSplitDNS returns the persisted per-domain resolver routes.
func (a *App) GetSplitDNS() ([]domain.SplitDNSRoute, error) {
	ctx, cancel := a.call()
	defer cancel()
	routes, err := a.client.SplitDNS(ctx)
	if err != nil {
		return nil, err
	}
	if routes == nil {
		routes = []domain.SplitDNSRoute{}
	}
	return routes, nil
}

// SetSplitDNS validates, persists, and applies the split-DNS selection (empty
// clears it).
func (a *App) SetSplitDNS(routes []domain.SplitDNSRoute) ([]domain.SplitDNSRoute, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetSplitDNS(ctx, routes)
}

// CheckUpdate asks the daemon's updater to check now: it verifies the signed
// release manifest and, when allowed, stages the update (download, verify,
// self-test) — which can take a minute. A daemon from before automatic
// updates is answered from GitHub Releases directly, in the same shape.
func (a *App) CheckUpdate() (domain.UpdateStatus, error) {
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
	defer cancel()
	st, err := a.client.UpdateCheck(ctx)
	var ae *apiclient.APIError
	if !errors.As(err, &ae) || (ae.StatusCode != http.StatusNotFound && ae.StatusCode != http.StatusServiceUnavailable) {
		return st, err
	}
	res, err := update.Check(ctx, nil, "", version)
	if err != nil {
		return domain.UpdateStatus{}, err
	}
	st = domain.UpdateStatus{Current: res.Current, Latest: res.Latest, Source: "github", State: "idle", LastCheck: time.Now(), NotesURL: res.URL,
		Action: "none", Reason: "up to date"}
	if res.Available {
		st.Action = "notify"
		st.Reason = res.Latest + " is available — this daemon predates automatic updates: install the new release (app and daemon)"
	}
	return st, nil
}

// InstallUpdate asks the daemon to install the available update; it
// restarts itself at the first quiet moment.
func (a *App) InstallUpdate() (domain.UpdateStatus, error) {
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Minute)
	defer cancel()
	return a.client.UpdateInstall(ctx)
}

// RollbackUpdate asks the daemon to go back to the version it replaced.
func (a *App) RollbackUpdate() error {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.UpdateRollback(ctx)
}

// OpenReleaseNotes opens a release page — only the project's own releases.
func (a *App) OpenReleaseNotes(url string) {
	if strings.HasPrefix(url, "https://github.com/Amirhat/riftroute/releases/") {
		wruntime.BrowserOpenURL(a.ctx, url)
	}
}

// GetDoctor runs the diagnostics battery.
func (a *App) GetDoctor() (domain.DoctorReport, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Doctor(ctx)
}

// GetLeaks returns detected IPv6/DNS leaks.
func (a *App) GetLeaks() ([]domain.Leak, error) {
	ctx, cancel := a.call()
	defer cancel()
	lk, err := a.client.Leaks(ctx)
	if err != nil {
		return nil, err
	}
	if lk == nil {
		lk = []domain.Leak{}
	}
	return lk, nil
}

// SetKillSwitch enables/disables the egress kill switch and returns its state.
func (a *App) SetKillSwitch(enabled bool) (bool, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetKillSwitch(ctx, enabled)
}

// SetKillSwitchApp chooses the VPN app whose own connection the kill switch
// lets out ("" = none).
func (a *App) SetKillSwitchApp(app string) error {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetKillSwitchApp(ctx, app)
}

// SetAutoApply toggles reconcile-on-network-change at runtime (persisted).
func (a *App) SetAutoApply(enabled bool) (bool, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetAutoApply(ctx, enabled)
}

// GetSnapshots lists snapshot metadata.
func (a *App) GetSnapshots() ([]domain.Snapshot, error) {
	ctx, cancel := a.call()
	defer cancel()
	snaps, err := a.client.Snapshots(ctx)
	if err != nil {
		return nil, err
	}
	if snaps == nil {
		snaps = []domain.Snapshot{}
	}
	return snaps, nil
}

// RestoreSnapshot restores a snapshot's captured profile set and reconciles
// (interactive — the returned pending tx feeds commit-confirm).
func (a *App) RestoreSnapshot(id string) (apiclient.ConfigResult, error) {
	ctx, cancel := a.changeCall()
	defer cancel()
	return a.client.RestoreSnapshot(ctx, id)
}

// Reachable reports whether the daemon is currently answering.
func (a *App) Reachable() bool {
	ctx, cancel := a.call()
	defer cancel()
	_, err := a.client.Ping(ctx)
	return err == nil
}

// Version returns the GUI build version.
func (a *App) Version() string { return version }

// GetPreferences returns the update mode and telemetry level.
func (a *App) GetPreferences() (domain.Preferences, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.Preferences(ctx)
}

// SetPreferences changes the update mode and/or telemetry level (unset fields
// keep their value) and returns the result.
func (a *App) SetPreferences(patch domain.PreferencesPatch) (domain.Preferences, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.SetPreferences(ctx, patch)
}

// GetTelemetryPreview returns the exact report the daemon would send now,
// and the last one it sent.
func (a *App) GetTelemetryPreview() (telemetry.Preview, error) {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.TelemetryPreview(ctx)
}

// TelemetryNoticeSeen records that the user has been told about telemetry.
func (a *App) TelemetryNoticeSeen() error {
	ctx, cancel := a.call()
	defer cancel()
	return a.client.TelemetryNoticeSeen(ctx)
}

// BuildNotes lists warnings about the daemon's build as seen from this app:
// a newer build installed but not yet running, or app and daemon out of step.
// Empty when all is well (or the daemon is unreachable).
func (a *App) BuildNotes() []string {
	ctx, cancel := a.call()
	defer cancel()
	notes := []string{}
	h, err := a.client.Health(ctx)
	if err != nil {
		return notes
	}
	if h.RestartRequired {
		notes = append(notes, "Restart needed: "+h.RestartReason)
	}
	if m := buildinfo.Mismatch(buildinfo.Current(version), h.Build); m != "" {
		notes = append(notes, strings.ToUpper(m[:1])+m[1:])
	}
	return notes
}
