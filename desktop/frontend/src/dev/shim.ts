// Dev-only Wails shim: lets the real UI run in a PLAIN BROWSER against a live
// riftrouted. Wire-up:
//
//   ./bin/riftrouted -socket /tmp/rr-dev.sock -db /tmp/rr-dev.db -provider fake &
//   go run ./tools/devbridge -uds /tmp/rr-dev.sock &   # TCP 127.0.0.1:8787
//   npm run dev                                        # vite proxies /rr-api → 8787
//
// main.tsx imports this ONLY when import.meta.env.DEV and window.go is absent,
// so nothing here ships in a production build. Native-dialog and daemon-
// lifecycle bindings are stubbed — everything else hits the real API.

type Json = Record<string, unknown> | unknown[] | null

class ApiError extends Error {
  body: Json
  constructor(msg: string, body: Json) {
    super(msg)
    this.body = body
  }
}

async function req(method: string, path: string, body?: unknown, raw?: string, progress?: string): Promise<any> {
  const headers: Record<string, string> = {}
  if (body !== undefined || raw !== undefined) headers['Content-Type'] = 'application/json'
  if (progress) headers['X-RR-Progress'] = progress
  const res = await fetch('/rr-api' + path, {
    method,
    headers,
    body: raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined,
  })
  const text = await res.text()
  let data: Json = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }
  if (!res.ok) {
    const msg =
      (data && !Array.isArray(data) && ((data as Record<string, unknown>).error as string)) || `HTTP ${res.status}`
    throw new ApiError(String(msg), data)
  }
  return data
}

// Mirrors desktop/app.go: a 4xx whose body carries validation issues is a
// RESULT for the UI to render inline, not a rejection.
async function issuesAreResults(p: Promise<any>): Promise<any> {
  try {
    return await p
  } catch (e) {
    if (e instanceof ApiError && e.body && !Array.isArray(e.body) && (e.body as Record<string, unknown>).issues) {
      return e.body
    }
    throw e
  }
}

// Runtime events, as desktop/app.go re-emits them from the daemon's event
// stream: rr:state, rr:connection, and rr:apply-progress for this page's
// own changes (change) — so the progress panel works in dev mode too.
type Listener = (...data: unknown[]) => void
const listeners = new Map<string, Set<Listener>>()
const emit = (name: string, data: unknown) => listeners.get(name)?.forEach((cb) => cb(data))
const ownChanges = new Set<string>()
let changeSeq = 0

// change mirrors changeCall: a change tagged with a fresh progress id,
// between a "started" and a "finished".
async function change<T>(run: (id: string) => Promise<T>, preview = false): Promise<T> {
  const id = `dev-${++changeSeq}`
  ownChanges.add(id)
  emit('rr:apply-progress', { id, step: 'started', preview })
  try {
    return await run(id)
  } finally {
    ownChanges.delete(id)
    emit('rr:apply-progress', { id, step: 'finished' })
  }
}

function streamEvents() {
  const es = new EventSource('/rr-api/events')
  es.onopen = () => emit('rr:connection', { reachable: true })
  es.onerror = () => emit('rr:connection', { reachable: false })
  es.onmessage = (m) => {
    let ev: { type?: string; data?: unknown }
    try {
      ev = JSON.parse(m.data)
    } catch {
      return
    }
    if (ev.type === 'state') emit('rr:state', ev.data)
    else if (ev.type === 'apply_progress') {
      if (ownChanges.has((ev.data as { id?: string })?.id ?? '')) emit('rr:apply-progress', ev.data)
    } else emit('rr:event', ev)
  }
}

const notInBrowser = (what: string) => () =>
  Promise.reject(new Error(`${what} needs the desktop app (browser dev mode)`))

const App = {
  GetState: () => req('GET', '/state'),
  GetRoutes: (f: string, o: string) => req('GET', `/routes?family=${f}&owner=${o}`).then((b) => b.routes ?? []),
  GetRules: () => req('GET', '/rules').then((b) => b.rules ?? []),
  GetInterfaces: () => req('GET', '/interfaces').then((b) => b.interfaces ?? []),
  Explain: (t: string) => req('POST', '/route/explain', { target: t }),
  GetProfiles: () => req('GET', '/profiles').then((b) => b.profiles ?? []),
  GetAudit: () => req('GET', '/audit').then((b) => b.events ?? []),
  GetSnapshots: () => req('GET', '/snapshots').then((b) => b.snapshots ?? []),
  RestoreSnapshot: (snap: string) =>
    change((id) =>
      issuesAreResults(req('POST', `/snapshots/${encodeURIComponent(snap)}/restore`, undefined, undefined, id)),
    ),
  GetDoctor: () => req('GET', '/doctor'),
  GetLeaks: () => req('GET', '/leaks').then((b) => b.leaks ?? []),
  GetFlows: () => req('GET', '/flows').then((b) => b.flows ?? []),
  GetLists: () => req('GET', '/lists').then((b) => b.lists ?? []),
  SaveList: (l: unknown) => req('POST', '/lists', l),
  DeleteList: (n: string) => req('DELETE', `/lists/${encodeURIComponent(n)}`).then(() => undefined),
  RefreshList: (n: string) => req('POST', `/lists/${encodeURIComponent(n)}/refresh`, {}),
  GetSplitDNS: () => req('GET', '/splitdns'),
  SetSplitDNS: (r: unknown[]) => req('PUT', '/splitdns', r).then(() => req('GET', '/splitdns')),
  GetSystemUsers: () => req('GET', '/system/users').then((b) => b.users ?? []),
  GetSystemApps: () => req('GET', '/system/apps').then((b) => b.apps ?? []),
  SetKillSwitch: (e: boolean, m: string) =>
    req('POST', '/killswitch', m ? { enabled: e, mode: m } : { enabled: e }).then((b) => b.kill_switch),
  SetAutoApply: (e: boolean) => req('PUT', '/autoapply', { enabled: e }).then((b) => b.auto_apply),
  PlanPreview: () => req('POST', '/plan', {}).then((b) => b.plan),
  Apply: (yes: boolean, t: number) =>
    change((id) => req('POST', '/apply', { dry_run: false, yes, confirm_timeout_sec: t }, undefined, id)),
  Confirm: (tx: string) => req('POST', '/confirm', { tx_id: tx }).then((b) => b.result),
  Rollback: (tx: string) => req('POST', '/rollback', { tx_id: tx }).then((b) => b.result),
  PanicFlush: () => req('POST', '/panic', {}).then(() => undefined),
  SetProfileEnabled: (name: string, enable: boolean) =>
    req('POST', `/profiles/${encodeURIComponent(name)}/${enable ? 'enable' : 'disable'}?apply=false`, {}),
  SaveProfile: (p: unknown, dry: boolean) =>
    change((id) => issuesAreResults(req('POST', `/profiles${dry ? '?dry_run=1' : ''}`, p, undefined, id)), dry),
  DeleteProfile: (n: string) =>
    change((id) => issuesAreResults(req('DELETE', `/profiles/${encodeURIComponent(n)}`, undefined, undefined, id))),
  ApplyConfigContent: (content: string, format: string, dry: boolean, yes: boolean) =>
    change((id) =>
      issuesAreResults(
        req('POST', `/config?format=${format}&dry_run=${dry ? 1 : 0}&yes=${yes ? 1 : 0}`, undefined, content, id),
      ),
      dry,
    ),
  RouteOp: (action: string, route: unknown, newRoute: unknown) =>
    change((id) =>
      issuesAreResults(
        req('POST', '/routes/ops', { action, route, new_route: action === 'replace' ? newRoute : undefined }, undefined, id),
      ),
    ),
  Reachable: () =>
    req('GET', '/healthz')
      .then(() => true)
      .catch(() => false),
  Version: () => req('GET', '/healthz').then((b) => `${b.version ?? '?'} · browser dev`),
  GetDaemonInfo: () =>
    Promise.resolve({ installed: true, reachable: true, can_manage: false, manager: 'browser dev bridge' }),
  InstallDaemon: notInBrowser('Daemon install'),
  StartDaemon: notInBrowser('Daemon start'),
  StopDaemon: notInBrowser('Daemon stop'),
  RestartDaemon: notInBrowser('Daemon restart'),
  UninstallDaemon: notInBrowser('Daemon uninstall'),
  // Native file dialogs: empty path = user cancelled (the UI treats it as a no-op).
  OpenConfigDialog: () => Promise.resolve({ path: '', name: '', format: 'yaml', content: '' }),
  ExportConfigDialog: () => Promise.resolve(''),
  CheckUpdate: () => req('POST', '/update/check'),
  InstallUpdate: () => req('POST', '/update/install'),
  RollbackUpdate: () => req('POST', '/update/rollback'),
  // Browser dev mode has no app bundle to replace.
  GetAppUpdate: async () => ({ state: 'unsupported', current: 'dev', why: 'the app runs in a browser (dev mode)' }),
  InstallAppUpdate: async () => {
    throw new Error('no app update in dev mode')
  },
  RestartApp: async () => {},
  OpenReleaseNotes: (url: string) => {
    window.open(url, '_blank', 'noopener')
    return Promise.resolve()
  },
  CreateBugReport: () => req('GET', '/bugreport'),
  SaveBugReport: notInBrowser('Saving a file'),
  OpenIssuePage: () => {
    window.open('https://github.com/Amirhat/riftroute/issues/new', '_blank', 'noopener')
    return Promise.resolve()
  },
  GetTunnels: () => req('GET', '/tunnels').then((b) => b ?? []),
  GetTunnelEngine: () => req('GET', '/tunnels/engine'),
  SaveTunnel: (spec: unknown) => issuesAreResults(req('POST', '/tunnels', spec)),
  DeleteTunnel: (n: string) => req('DELETE', `/tunnels/${encodeURIComponent(n)}`).then(() => undefined),
  ConnectTunnel: (n: string) => req('POST', `/tunnels/${encodeURIComponent(n)}/connect`, {}),
  DisconnectTunnel: (n: string) => req('POST', `/tunnels/${encodeURIComponent(n)}/disconnect`, {}),
  // No native file dialog in a browser: hand back a sample profile so the
  // editor flow can be exercised against a -provider fake daemon.
  OpenTunnelProfileDialog: () =>
    Promise.resolve({
      path: '/dev/sample.ovpn',
      name: 'sample.ovpn (browser dev)',
      config:
        'client\ndev tun\nremote 198.51.100.7 1194 tcp\nauth-user-pass\nredirect-gateway def1\nuser nobody\ngroup nogroup\n<ca>\nCA\n</ca>\n',
      servers: ['198.51.100.7:1194/tcp'],
      needs_auth: true,
      ignored: ['group', 'redirect-gateway', 'user'],
      username: '',
      password: '',
      error: '',
      files: [], // the sample carries its <ca> inline
    }),
  GetPreferences: () => req('GET', '/preferences'),
  SetPreferences: (patch: unknown) => req('PUT', '/preferences', patch),
  GetTelemetryPreview: () => req('GET', '/telemetry'),
  TelemetryNoticeSeen: () => req('POST', '/telemetry/notice'),
  // No app build in browser dev mode: only the daemon's own restart warning.
  BuildNotes: () =>
    req('GET', '/healthz').then((b) =>
      b?.health?.restart_required ? [`Restart needed: ${b.health.restart_reason}`] : [],
    ),
}

;(window as unknown as Record<string, unknown>).go = { main: { App } }
;(window as unknown as Record<string, unknown>).runtime = {
  EventsOn(name: string, cb: Listener) {
    if (!listeners.has(name)) listeners.set(name, new Set())
    listeners.get(name)!.add(cb)
    return () => listeners.get(name)?.delete(cb)
  },
}
streamEvents()
// Dev-only: fire a runtime event from the console (e.g. to look at the change
// progress panel through a slow change without making one).
;(window as unknown as Record<string, unknown>).__rrEmit = emit
console.info('[riftroute] browser dev shim active — bindings proxied via /rr-api')

export {}
