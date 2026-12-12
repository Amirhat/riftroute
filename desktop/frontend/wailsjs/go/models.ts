export namespace apiclient {
	
	export class ConfigResult {
	    issues?: config.Issue[];
	    plan?: domain.Plan;
	    diff?: domain.Diff;
	    result?: safety.Result;
	    apply_error?: string;
	
	    static createFrom(source: any = {}) {
	        return new ConfigResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.issues = this.convertValues(source["issues"], config.Issue);
	        this.plan = this.convertValues(source["plan"], domain.Plan);
	        this.diff = this.convertValues(source["diff"], domain.Diff);
	        this.result = this.convertValues(source["result"], safety.Result);
	        this.apply_error = source["apply_error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TunnelResult {
	    tunnel?: domain.TunnelStatus;
	    issues?: config.Issue[];
	
	    static createFrom(source: any = {}) {
	        return new TunnelResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.tunnel = this.convertValues(source["tunnel"], domain.TunnelStatus);
	        this.issues = this.convertValues(source["issues"], config.Issue);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace appupdate {
	
	export class Status {
	    state: string;
	    current: string;
	    target?: string;
	    why?: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.current = source["current"];
	        this.target = source["target"];
	        this.why = source["why"];
	        this.error = source["error"];
	    }
	}

}

export namespace config {
	
	export class Issue {
	    severity: string;
	    line?: number;
	    field?: string;
	    msg: string;
	
	    static createFrom(source: any = {}) {
	        return new Issue(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.severity = source["severity"];
	        this.line = source["line"];
	        this.field = source["field"];
	        this.msg = source["msg"];
	    }
	}

}

export namespace domain {
	
	export class ApplyTiming {
	    total_ms: number;
	    wait_ms: number;
	    build_ms: number;
	    check_ms: number;
	    exec_ms: number;
	
	    static createFrom(source: any = {}) {
	        return new ApplyTiming(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.total_ms = source["total_ms"];
	        this.wait_ms = source["wait_ms"];
	        this.build_ms = source["build_ms"];
	        this.check_ms = source["check_ms"];
	        this.exec_ms = source["exec_ms"];
	    }
	}
	export class ManagedRule {
	    priority: number;
	    selector: string;
	    table: string;
	    family: string;
	    proto?: string;
	    route_to_iface?: string;
	    route_to_gw?: string;
	    profile_id: string;
	    // Go type: time
	    created_at: any;
	
	    static createFrom(source: any = {}) {
	        return new ManagedRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.priority = source["priority"];
	        this.selector = source["selector"];
	        this.table = source["table"];
	        this.family = source["family"];
	        this.proto = source["proto"];
	        this.route_to_iface = source["route_to_iface"];
	        this.route_to_gw = source["route_to_gw"];
	        this.profile_id = source["profile_id"];
	        this.created_at = this.convertValues(source["created_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ManagedRoute {
	    dst_cidr: string;
	    gateway?: string;
	    iface: string;
	    metric: number;
	    family: string;
	    owner: string;
	    proto?: string;
	    table?: string;
	    profile?: string;
	    cloned?: boolean;
	    scoped?: boolean;
	    reject?: boolean;
	    profile_id: string;
	    // Go type: time
	    created_at: any;
	
	    static createFrom(source: any = {}) {
	        return new ManagedRoute(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.dst_cidr = source["dst_cidr"];
	        this.gateway = source["gateway"];
	        this.iface = source["iface"];
	        this.metric = source["metric"];
	        this.family = source["family"];
	        this.owner = source["owner"];
	        this.proto = source["proto"];
	        this.table = source["table"];
	        this.profile = source["profile"];
	        this.cloned = source["cloned"];
	        this.scoped = source["scoped"];
	        this.reject = source["reject"];
	        this.profile_id = source["profile_id"];
	        this.created_at = this.convertValues(source["created_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PlanOp {
	    kind: string;
	    route?: ManagedRoute;
	    rule?: ManagedRule;
	    command: string[];
	    human: string;
	
	    static createFrom(source: any = {}) {
	        return new PlanOp(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kind = source["kind"];
	        this.route = this.convertValues(source["route"], ManagedRoute);
	        this.rule = this.convertValues(source["rule"], ManagedRule);
	        this.command = source["command"];
	        this.human = source["human"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Plan {
	    ops: PlanOp[];
	    inverse: PlanOp[];
	
	    static createFrom(source: any = {}) {
	        return new Plan(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ops = this.convertValues(source["ops"], PlanOp);
	        this.inverse = this.convertValues(source["inverse"], PlanOp);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AuditEvent {
	    id: number;
	    // Go type: time
	    ts: any;
	    actor: string;
	    action: string;
	    profile?: string;
	    plan?: Plan;
	    result: string;
	    rollback?: boolean;
	    reason?: string;
	    codes?: string[];
	    timing?: ApplyTiming;
	
	    static createFrom(source: any = {}) {
	        return new AuditEvent(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.ts = this.convertValues(source["ts"], null);
	        this.actor = source["actor"];
	        this.action = source["action"];
	        this.profile = source["profile"];
	        this.plan = this.convertValues(source["plan"], Plan);
	        this.result = source["result"];
	        this.rollback = source["rollback"];
	        this.reason = source["reason"];
	        this.codes = source["codes"];
	        this.timing = this.convertValues(source["timing"], ApplyTiming);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BugReport {
	    text: string;
	    redactions: number;
	    // Go type: time
	    generated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new BugReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.text = source["text"];
	        this.redactions = source["redactions"];
	        this.generated_at = this.convertValues(source["generated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BuildInfo {
	    version: string;
	    module_version?: string;
	    commit?: string;
	    commit_time?: string;
	    modified?: boolean;
	    go_version?: string;
	    platform?: string;
	    summary?: string;
	
	    static createFrom(source: any = {}) {
	        return new BuildInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.module_version = source["module_version"];
	        this.commit = source["commit"];
	        this.commit_time = source["commit_time"];
	        this.modified = source["modified"];
	        this.go_version = source["go_version"];
	        this.platform = source["platform"];
	        this.summary = source["summary"];
	    }
	}
	export class Capabilities {
	    platform: string;
	    policy_routing: boolean;
	    fwmark: boolean;
	    per_app_routing: boolean;
	    proto_tag: boolean;
	    ipv6: boolean;
	    kill_switch: boolean;
	    iface_scoping: boolean;
	    backend?: string;
	
	    static createFrom(source: any = {}) {
	        return new Capabilities(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.platform = source["platform"];
	        this.policy_routing = source["policy_routing"];
	        this.fwmark = source["fwmark"];
	        this.per_app_routing = source["per_app_routing"];
	        this.proto_tag = source["proto_tag"];
	        this.ipv6 = source["ipv6"];
	        this.kill_switch = source["kill_switch"];
	        this.iface_scoping = source["iface_scoping"];
	        this.backend = source["backend"];
	    }
	}
	export class DNSState {
	    servers: string[];
	    search_domains?: string[];
	    iface?: string;
	
	    static createFrom(source: any = {}) {
	        return new DNSState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.servers = source["servers"];
	        this.search_domains = source["search_domains"];
	        this.iface = source["iface"];
	    }
	}
	export class DefaultRoute {
	    family: string;
	    present: boolean;
	    gateway?: string;
	    iface?: string;
	    owner: string;
	    via_vpn: boolean;
	
	    static createFrom(source: any = {}) {
	        return new DefaultRoute(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.family = source["family"];
	        this.present = source["present"];
	        this.gateway = source["gateway"];
	        this.iface = source["iface"];
	        this.owner = source["owner"];
	        this.via_vpn = source["via_vpn"];
	    }
	}
	export class Route {
	    dst_cidr: string;
	    gateway?: string;
	    iface: string;
	    metric: number;
	    family: string;
	    owner: string;
	    proto?: string;
	    table?: string;
	    profile?: string;
	    cloned?: boolean;
	    scoped?: boolean;
	    reject?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Route(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.dst_cidr = source["dst_cidr"];
	        this.gateway = source["gateway"];
	        this.iface = source["iface"];
	        this.metric = source["metric"];
	        this.family = source["family"];
	        this.owner = source["owner"];
	        this.proto = source["proto"];
	        this.table = source["table"];
	        this.profile = source["profile"];
	        this.cloned = source["cloned"];
	        this.scoped = source["scoped"];
	        this.reject = source["reject"];
	    }
	}
	export class DiffEntry {
	    action: string;
	    route: Route;
	
	    static createFrom(source: any = {}) {
	        return new DiffEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.action = source["action"];
	        this.route = this.convertValues(source["route"], Route);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Diff {
	    entries: DiffEntry[];
	    adds: number;
	    dels: number;
	    changes: number;
	    in_sync: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Diff(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.entries = this.convertValues(source["entries"], DiffEntry);
	        this.adds = source["adds"];
	        this.dels = source["dels"];
	        this.changes = source["changes"];
	        this.in_sync = source["in_sync"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class DoctorCheck {
	    name: string;
	    status: string;
	    detail: string;
	    fix?: string;
	
	    static createFrom(source: any = {}) {
	        return new DoctorCheck(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.status = source["status"];
	        this.detail = source["detail"];
	        this.fix = source["fix"];
	    }
	}
	export class DoctorReport {
	    checks: DoctorCheck[];
	    pass: number;
	    warn: number;
	    fail: number;
	    ok: boolean;
	    // Go type: time
	    generated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new DoctorReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.checks = this.convertValues(source["checks"], DoctorCheck);
	        this.pass = source["pass"];
	        this.warn = source["warn"];
	        this.fail = source["fail"];
	        this.ok = source["ok"];
	        this.generated_at = this.convertValues(source["generated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class HeldRoute {
	    route: Route;
	    // Go type: time
	    until: any;
	
	    static createFrom(source: any = {}) {
	        return new HeldRoute(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.route = this.convertValues(source["route"], Route);
	        this.until = this.convertValues(source["until"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DriftStatus {
	    pending: boolean;
	    adds: number;
	    dels: number;
	    reason?: string;
	    missing?: number;
	    held?: HeldRoute[];
	    taken?: Route[];
	
	    static createFrom(source: any = {}) {
	        return new DriftStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pending = source["pending"];
	        this.adds = source["adds"];
	        this.dels = source["dels"];
	        this.reason = source["reason"];
	        this.missing = source["missing"];
	        this.held = this.convertValues(source["held"], HeldRoute);
	        this.taken = this.convertValues(source["taken"], Route);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Flow {
	    proto: string;
	    local: string;
	    remote: string;
	    state?: string;
	    process?: string;
	    pid?: string;
	    iface?: string;
	    via_vpn: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Flow(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proto = source["proto"];
	        this.local = source["local"];
	        this.remote = source["remote"];
	        this.state = source["state"];
	        this.process = source["process"];
	        this.pid = source["pid"];
	        this.iface = source["iface"];
	        this.via_vpn = source["via_vpn"];
	    }
	}
	export class Health {
	    daemon: string;
	    reason?: string;
	    version: string;
	    provider: string;
	    uptime_seconds: number;
	    pid: number;
	    build: BuildInfo;
	    binary?: string;
	    // Go type: time
	    started_at: any;
	    restart_required?: boolean;
	    restart_reason?: string;
	    schema_version?: number;
	
	    static createFrom(source: any = {}) {
	        return new Health(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.daemon = source["daemon"];
	        this.reason = source["reason"];
	        this.version = source["version"];
	        this.provider = source["provider"];
	        this.uptime_seconds = source["uptime_seconds"];
	        this.pid = source["pid"];
	        this.build = this.convertValues(source["build"], BuildInfo);
	        this.binary = source["binary"];
	        this.started_at = this.convertValues(source["started_at"], null);
	        this.restart_required = source["restart_required"];
	        this.restart_reason = source["restart_reason"];
	        this.schema_version = source["schema_version"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class Iface {
	    name: string;
	    up: boolean;
	    kind: string;
	    addrs: string[];
	    mtu?: number;
	    is_vpn: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Iface(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.up = source["up"];
	        this.kind = source["kind"];
	        this.addrs = source["addrs"];
	        this.mtu = source["mtu"];
	        this.is_vpn = source["is_vpn"];
	    }
	}
	export class KillSwitchApp {
	    key: string;
	    name: string;
	
	    static createFrom(source: any = {}) {
	        return new KillSwitchApp(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.name = source["name"];
	    }
	}
	export class Leak {
	    kind: string;
	    severity: string;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new Leak(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kind = source["kind"];
	        this.severity = source["severity"];
	        this.detail = source["detail"];
	    }
	}
	export class List {
	    name: string;
	    static?: string[];
	    source?: string;
	    refresh?: string;
	    // Go type: time
	    last_fetched?: any;
	    checksum?: string;
	    resolved?: string[];
	
	    static createFrom(source: any = {}) {
	        return new List(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.static = source["static"];
	        this.source = source["source"];
	        this.refresh = source["refresh"];
	        this.last_fetched = this.convertValues(source["last_fetched"], null);
	        this.checksum = source["checksum"];
	        this.resolved = source["resolved"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	
	export class PolicyRule {
	    priority: number;
	    selector: string;
	    table: string;
	    family: string;
	    proto?: string;
	    route_to_iface?: string;
	    route_to_gw?: string;
	
	    static createFrom(source: any = {}) {
	        return new PolicyRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.priority = source["priority"];
	        this.selector = source["selector"];
	        this.table = source["table"];
	        this.family = source["family"];
	        this.proto = source["proto"];
	        this.route_to_iface = source["route_to_iface"];
	        this.route_to_gw = source["route_to_gw"];
	    }
	}
	export class Preferences {
	    updates: string;
	    telemetry: string;
	
	    static createFrom(source: any = {}) {
	        return new Preferences(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.updates = source["updates"];
	        this.telemetry = source["telemetry"];
	    }
	}
	export class PreferencesPatch {
	    updates?: string;
	    telemetry?: string;
	
	    static createFrom(source: any = {}) {
	        return new PreferencesPatch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.updates = source["updates"];
	        this.telemetry = source["telemetry"];
	    }
	}
	export class Rule {
	    type: string;
	    value: string;
	    comment?: string;
	
	    static createFrom(source: any = {}) {
	        return new Rule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.value = source["value"];
	        this.comment = source["comment"];
	    }
	}
	export class Profile {
	    id: string;
	    name: string;
	    description?: string;
	    enabled: boolean;
	    mode: string;
	    gateway: string;
	    priority: number;
	    rules: Rule[];
	    lists: string[];
	    ip_version?: string[];
	    tunnel?: string;
	
	    static createFrom(source: any = {}) {
	        return new Profile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.description = source["description"];
	        this.enabled = source["enabled"];
	        this.mode = source["mode"];
	        this.gateway = source["gateway"];
	        this.priority = source["priority"];
	        this.rules = this.convertValues(source["rules"], Rule);
	        this.lists = source["lists"];
	        this.ip_version = source["ip_version"];
	        this.tunnel = source["tunnel"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ProfileStatus {
	    id: string;
	    name: string;
	    enabled: boolean;
	    mode: string;
	    rule_count: number;
	    applied: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ProfileStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.enabled = source["enabled"];
	        this.mode = source["mode"];
	        this.rule_count = source["rule_count"];
	        this.applied = source["applied"];
	    }
	}
	
	export class RouteDecision {
	    target: string;
	    source: string;
	    matched_cidr?: string;
	    gateway?: string;
	    iface: string;
	    family: string;
	    owner?: string;
	    profile?: string;
	    via_vpn: boolean;
	    tunnel?: string;
	    tunnel_type?: string;
	    kept_out_of?: string;
	    reachable: boolean;
	    rejected?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RouteDecision(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target = source["target"];
	        this.source = source["source"];
	        this.matched_cidr = source["matched_cidr"];
	        this.gateway = source["gateway"];
	        this.iface = source["iface"];
	        this.family = source["family"];
	        this.owner = source["owner"];
	        this.profile = source["profile"];
	        this.via_vpn = source["via_vpn"];
	        this.tunnel = source["tunnel"];
	        this.tunnel_type = source["tunnel_type"];
	        this.kept_out_of = source["kept_out_of"];
	        this.reachable = source["reachable"];
	        this.rejected = source["rejected"];
	    }
	}
	export class RouteExplain {
	    target: string;
	    resolved?: string[];
	    kernel: RouteDecision;
	    simulated?: RouteDecision;
	    drift: boolean;
	    note?: string;
	
	    static createFrom(source: any = {}) {
	        return new RouteExplain(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target = source["target"];
	        this.resolved = source["resolved"];
	        this.kernel = this.convertValues(source["kernel"], RouteDecision);
	        this.simulated = this.convertValues(source["simulated"], RouteDecision);
	        this.drift = source["drift"];
	        this.note = source["note"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class Snapshot {
	    id: string;
	    // Go type: time
	    created_at: any;
	    reason: string;
	    routes_v4: Route[];
	    routes_v6: Route[];
	    rules?: PolicyRule[];
	    defaults: DefaultRoute[];
	    dns: DNSState;
	    profiles: Profile[];
	    restorable?: boolean;
	    format?: number;
	
	    static createFrom(source: any = {}) {
	        return new Snapshot(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.created_at = this.convertValues(source["created_at"], null);
	        this.reason = source["reason"];
	        this.routes_v4 = this.convertValues(source["routes_v4"], Route);
	        this.routes_v6 = this.convertValues(source["routes_v6"], Route);
	        this.rules = this.convertValues(source["rules"], PolicyRule);
	        this.defaults = this.convertValues(source["defaults"], DefaultRoute);
	        this.dns = this.convertValues(source["dns"], DNSState);
	        this.profiles = this.convertValues(source["profiles"], Profile);
	        this.restorable = source["restorable"];
	        this.format = source["format"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SplitDNSRoute {
	    domain: string;
	    resolver: string;
	    port?: number;
	
	    static createFrom(source: any = {}) {
	        return new SplitDNSRoute(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.domain = source["domain"];
	        this.resolver = source["resolver"];
	        this.port = source["port"];
	    }
	}
	export class TunnelProfileRef {
	    id: string;
	    name: string;
	    enabled: boolean;
	    routes: number;
	
	    static createFrom(source: any = {}) {
	        return new TunnelProfileRef(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.enabled = source["enabled"];
	        this.routes = source["routes"];
	    }
	}
	export class TunnelExcept {
	    net: string;
	    reason: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelExcept(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.net = source["net"];
	        this.reason = source["reason"];
	    }
	}
	export class TunnelNarrowed {
	    route: string;
	    except: TunnelExcept[];
	
	    static createFrom(source: any = {}) {
	        return new TunnelNarrowed(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.route = source["route"];
	        this.except = this.convertValues(source["except"], TunnelExcept);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TunnelBlocked {
	    route: string;
	    reason: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelBlocked(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.route = source["route"];
	        this.reason = source["reason"];
	    }
	}
	export class TunnelStatus {
	    name: string;
	    type: string;
	    via: string;
	    routes: string[];
	    auto_connect: boolean;
	    when_down: string;
	    all_traffic?: boolean;
	    dns_override?: string[];
	    dns?: string[];
	    dns_note?: string;
	    blocking?: boolean;
	    username?: string;
	    has_password: boolean;
	    needs_auth: boolean;
	    servers: string[];
	    ignored?: string[];
	    blocked?: TunnelBlocked[];
	    narrowed?: TunnelNarrowed[];
	    captured?: TunnelBlocked[];
	    // Go type: time
	    cert_expires?: any;
	    profiles?: TunnelProfileRef[];
	    unreadable?: boolean;
	    state: string;
	    detail?: string;
	    iface?: string;
	    local_ip?: string;
	    server?: string;
	    // Go type: time
	    since?: any;
	    last_error?: string;
	    bytes_in: number;
	    bytes_out: number;
	
	    static createFrom(source: any = {}) {
	        return new TunnelStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.via = source["via"];
	        this.routes = source["routes"];
	        this.auto_connect = source["auto_connect"];
	        this.when_down = source["when_down"];
	        this.all_traffic = source["all_traffic"];
	        this.dns_override = source["dns_override"];
	        this.dns = source["dns"];
	        this.dns_note = source["dns_note"];
	        this.blocking = source["blocking"];
	        this.username = source["username"];
	        this.has_password = source["has_password"];
	        this.needs_auth = source["needs_auth"];
	        this.servers = source["servers"];
	        this.ignored = source["ignored"];
	        this.blocked = this.convertValues(source["blocked"], TunnelBlocked);
	        this.narrowed = this.convertValues(source["narrowed"], TunnelNarrowed);
	        this.captured = this.convertValues(source["captured"], TunnelBlocked);
	        this.cert_expires = this.convertValues(source["cert_expires"], null);
	        this.profiles = this.convertValues(source["profiles"], TunnelProfileRef);
	        this.unreadable = source["unreadable"];
	        this.state = source["state"];
	        this.detail = source["detail"];
	        this.iface = source["iface"];
	        this.local_ip = source["local_ip"];
	        this.server = source["server"];
	        this.since = this.convertValues(source["since"], null);
	        this.last_error = source["last_error"];
	        this.bytes_in = source["bytes_in"];
	        this.bytes_out = source["bytes_out"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TailscaleStatus {
	    iface: string;
	    exit_node: boolean;
	    networks: string[];
	
	    static createFrom(source: any = {}) {
	        return new TailscaleStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.iface = source["iface"];
	        this.exit_node = source["exit_node"];
	        this.networks = source["networks"];
	    }
	}
	export class UpdateStatus {
	    mode: string;
	    current: string;
	    state: string;
	    // Go type: time
	    last_check: any;
	    latest?: string;
	    source?: string;
	    action?: string;
	    reason?: string;
	    notes_url?: string;
	    error?: string;
	    staged?: string;
	    rolled_back_from?: string;
	    rolled_back_by?: string;
	    // Go type: time
	    installed_at: any;
	    can_roll_back: boolean;
	    self_updatable: boolean;
	    probation?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new UpdateStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.current = source["current"];
	        this.state = source["state"];
	        this.last_check = this.convertValues(source["last_check"], null);
	        this.latest = source["latest"];
	        this.source = source["source"];
	        this.action = source["action"];
	        this.reason = source["reason"];
	        this.notes_url = source["notes_url"];
	        this.error = source["error"];
	        this.staged = source["staged"];
	        this.rolled_back_from = source["rolled_back_from"];
	        this.rolled_back_by = source["rolled_back_by"];
	        this.installed_at = this.convertValues(source["installed_at"], null);
	        this.can_roll_back = source["can_roll_back"];
	        this.self_updatable = source["self_updatable"];
	        this.probation = source["probation"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class VPNStatus {
	    active: boolean;
	    interfaces: string[];
	
	    static createFrom(source: any = {}) {
	        return new VPNStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.active = source["active"];
	        this.interfaces = source["interfaces"];
	    }
	}
	export class State {
	    health: Health;
	    capabilities: Capabilities;
	    vpn: VPNStatus;
	    interfaces: Iface[];
	    defaults: DefaultRoute[];
	    dns: DNSState;
	    profiles: ProfileStatus[];
	    drift: DriftStatus;
	    managed_route_count: number;
	    managed_rule_count: number;
	    auto_apply: boolean;
	    kill_switch: boolean;
	    kill_switch_notice?: string;
	    kill_switch_app?: string;
	    kill_switch_apps?: KillSwitchApp[];
	    preferences: Preferences;
	    update?: UpdateStatus;
	    tailscale?: TailscaleStatus;
	    telemetry_notice?: boolean;
	    tunnels?: TunnelStatus[];
	    // Go type: time
	    generated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new State(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.health = this.convertValues(source["health"], Health);
	        this.capabilities = this.convertValues(source["capabilities"], Capabilities);
	        this.vpn = this.convertValues(source["vpn"], VPNStatus);
	        this.interfaces = this.convertValues(source["interfaces"], Iface);
	        this.defaults = this.convertValues(source["defaults"], DefaultRoute);
	        this.dns = this.convertValues(source["dns"], DNSState);
	        this.profiles = this.convertValues(source["profiles"], ProfileStatus);
	        this.drift = this.convertValues(source["drift"], DriftStatus);
	        this.managed_route_count = source["managed_route_count"];
	        this.managed_rule_count = source["managed_rule_count"];
	        this.auto_apply = source["auto_apply"];
	        this.kill_switch = source["kill_switch"];
	        this.kill_switch_notice = source["kill_switch_notice"];
	        this.kill_switch_app = source["kill_switch_app"];
	        this.kill_switch_apps = this.convertValues(source["kill_switch_apps"], KillSwitchApp);
	        this.preferences = this.convertValues(source["preferences"], Preferences);
	        this.update = this.convertValues(source["update"], UpdateStatus);
	        this.tailscale = this.convertValues(source["tailscale"], TailscaleStatus);
	        this.telemetry_notice = source["telemetry_notice"];
	        this.tunnels = this.convertValues(source["tunnels"], TunnelStatus);
	        this.generated_at = this.convertValues(source["generated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	export class TunnelInstall {
	    system: string;
	    action?: string;
	    commands?: string[];
	    note?: string;
	    url?: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelInstall(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.system = source["system"];
	        this.action = source["action"];
	        this.commands = source["commands"];
	        this.note = source["note"];
	        this.url = source["url"];
	    }
	}
	export class TunnelEngine {
	    available: boolean;
	    path?: string;
	    version?: string;
	    problem?: string;
	    install?: TunnelInstall;
	    ikev2?: TunnelEngine;
	    l2tp?: TunnelEngine;
	
	    static createFrom(source: any = {}) {
	        return new TunnelEngine(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.path = source["path"];
	        this.version = source["version"];
	        this.problem = source["problem"];
	        this.install = this.convertValues(source["install"], TunnelInstall);
	        this.ikev2 = this.convertValues(source["ikev2"], TunnelEngine);
	        this.l2tp = this.convertValues(source["l2tp"], TunnelEngine);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	
	export class TunnelSpec {
	    name: string;
	    type: string;
	    config?: string;
	    username?: string;
	    password?: string;
	    via: string;
	    routes: string[];
	    auto_connect: boolean;
	    when_down?: string;
	    all_traffic?: boolean;
	    dns?: string[];
	
	    static createFrom(source: any = {}) {
	        return new TunnelSpec(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.type = source["type"];
	        this.config = source["config"];
	        this.username = source["username"];
	        this.password = source["password"];
	        this.via = source["via"];
	        this.routes = source["routes"];
	        this.auto_connect = source["auto_connect"];
	        this.when_down = source["when_down"];
	        this.all_traffic = source["all_traffic"];
	        this.dns = source["dns"];
	    }
	}
	
	

}

export namespace main {
	
	export class ConfigFile {
	    path: string;
	    name: string;
	    format: string;
	    content: string;
	
	    static createFrom(source: any = {}) {
	        return new ConfigFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.format = source["format"];
	        this.content = source["content"];
	    }
	}
	export class DaemonInfo {
	    manager: string;
	    installed: boolean;
	    loaded: boolean;
	    reachable: boolean;
	    version?: string;
	    can_manage: boolean;
	
	    static createFrom(source: any = {}) {
	        return new DaemonInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.manager = source["manager"];
	        this.installed = source["installed"];
	        this.loaded = source["loaded"];
	        this.reachable = source["reachable"];
	        this.version = source["version"];
	        this.can_manage = source["can_manage"];
	    }
	}
	export class TunnelProfileFile {
	    path: string;
	    name: string;
	    type: string;
	    config: string;
	    servers: string[];
	    needs_auth: boolean;
	    ignored: string[];
	    files: string[];
	    username: string;
	    password: string;
	    error: string;
	    cert_expires?: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelProfileFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.type = source["type"];
	        this.config = source["config"];
	        this.servers = source["servers"];
	        this.needs_auth = source["needs_auth"];
	        this.ignored = source["ignored"];
	        this.files = source["files"];
	        this.username = source["username"];
	        this.password = source["password"];
	        this.error = source["error"];
	        this.cert_expires = source["cert_expires"];
	    }
	}

}

export namespace safety {
	
	export class Violation {
	    rule: string;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new Violation(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.rule = source["rule"];
	        this.detail = source["detail"];
	    }
	}
	export class Result {
	    tx_id?: string;
	    plan: domain.Plan;
	    diff: domain.Diff;
	    violations?: Violation[];
	    status: string;
	    needs_confirm: boolean;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.tx_id = source["tx_id"];
	        this.plan = this.convertValues(source["plan"], domain.Plan);
	        this.diff = this.convertValues(source["diff"], domain.Diff);
	        this.violations = this.convertValues(source["violations"], Violation);
	        this.status = source["status"];
	        this.needs_confirm = source["needs_confirm"];
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace sysinfo {
	
	export class App {
	    value: string;
	    name: string;
	
	    static createFrom(source: any = {}) {
	        return new App(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.value = source["value"];
	        this.name = source["name"];
	    }
	}
	export class User {
	    uid: string;
	    username: string;
	    full_name?: string;
	
	    static createFrom(source: any = {}) {
	        return new User(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.uid = source["uid"];
	        this.username = source["username"];
	        this.full_name = source["full_name"];
	    }
	}

}

export namespace telemetry {
	
	export class App {
	    version: string;
	    channel: string;
	    os: string;
	    os_major: number;
	    distro?: string;
	    arch: string;
	    service: boolean;
	
	    static createFrom(source: any = {}) {
	        return new App(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.channel = source["channel"];
	        this.os = source["os"];
	        this.os_major = source["os_major"];
	        this.distro = source["distro"];
	        this.arch = source["arch"];
	        this.service = source["service"];
	    }
	}
	export class Applies {
	    applied: number;
	    auto: number;
	    failed: number;
	    refused: Record<string, number>;
	    rolled_back: Record<string, number>;
	    slow: number;
	    ms: Record<string, number>;
	
	    static createFrom(source: any = {}) {
	        return new Applies(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.applied = source["applied"];
	        this.auto = source["auto"];
	        this.failed = source["failed"];
	        this.refused = source["refused"];
	        this.rolled_back = source["rolled_back"];
	        this.slow = source["slow"];
	        this.ms = source["ms"];
	    }
	}
	export class Daemon {
	    starts: number;
	    unclean: number;
	    panics?: number;
	
	    static createFrom(source: any = {}) {
	        return new Daemon(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.starts = source["starts"];
	        this.unclean = source["unclean"];
	        this.panics = source["panics"];
	    }
	}
	export class Events {
	    killswitch_safe_mode: number;
	    dns_failures: number;
	
	    static createFrom(source: any = {}) {
	        return new Events(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.killswitch_safe_mode = source["killswitch_safe_mode"];
	        this.dns_failures = source["dns_failures"];
	    }
	}
	export class TunnelSessions {
	    connected: number;
	    drops: number;
	    gave_up: number;
	    failed: Record<string, number>;
	
	    static createFrom(source: any = {}) {
	        return new TunnelSessions(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.connected = source["connected"];
	        this.drops = source["drops"];
	        this.gave_up = source["gave_up"];
	        this.failed = source["failed"];
	    }
	}
	export class Usage {
	    profiles: number;
	    profiles_enabled: number;
	    profile_modes: Record<string, number>;
	    rules: Record<string, number>;
	    lists: number;
	    lists_remote: number;
	    tunnels: Record<string, number>;
	    tunnels_block: number;
	    tunnels_direct: number;
	    kill_switch: boolean;
	    split_dns: boolean;
	    auto_apply: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Usage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.profiles = source["profiles"];
	        this.profiles_enabled = source["profiles_enabled"];
	        this.profile_modes = source["profile_modes"];
	        this.rules = source["rules"];
	        this.lists = source["lists"];
	        this.lists_remote = source["lists_remote"];
	        this.tunnels = source["tunnels"];
	        this.tunnels_block = source["tunnels_block"];
	        this.tunnels_direct = source["tunnels_direct"];
	        this.kill_switch = source["kill_switch"];
	        this.split_dns = source["split_dns"];
	        this.auto_apply = source["auto_apply"];
	    }
	}
	export class Updates {
	    installed: number;
	    rolled_back_health: number;
	    rolled_back_user: number;
	    skipped_broken: number;
	    helpers_repaired: number;
	    check_failed: number;
	
	    static createFrom(source: any = {}) {
	        return new Updates(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.installed = source["installed"];
	        this.rolled_back_health = source["rolled_back_health"];
	        this.rolled_back_user = source["rolled_back_user"];
	        this.skipped_broken = source["skipped_broken"];
	        this.helpers_repaired = source["helpers_repaired"];
	        this.check_failed = source["check_failed"];
	    }
	}
	export class Report {
	    schema: number;
	    install: string;
	    level: string;
	    day: string;
	    app: App;
	    daemon: Daemon;
	    updates: Updates;
	    usage?: Usage;
	    applies?: Applies;
	    tunnel_sessions?: Record<string, TunnelSessions>;
	    events?: Events;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.schema = source["schema"];
	        this.install = source["install"];
	        this.level = source["level"];
	        this.day = source["day"];
	        this.app = this.convertValues(source["app"], App);
	        this.daemon = this.convertValues(source["daemon"], Daemon);
	        this.updates = this.convertValues(source["updates"], Updates);
	        this.usage = this.convertValues(source["usage"], Usage);
	        this.applies = this.convertValues(source["applies"], Applies);
	        this.tunnel_sessions = this.convertValues(source["tunnel_sessions"], TunnelSessions, true);
	        this.events = this.convertValues(source["events"], Events);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Preview {
	    level: string;
	    next?: Report;
	    // Go type: time
	    next_at?: any;
	    waiting?: string;
	    // Go type: time
	    last_sent?: any;
	    last?: Report;
	    notice_seen: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Preview(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.level = source["level"];
	        this.next = this.convertValues(source["next"], Report);
	        this.next_at = this.convertValues(source["next_at"], null);
	        this.waiting = source["waiting"];
	        this.last_sent = this.convertValues(source["last_sent"], null);
	        this.last = this.convertValues(source["last"], Report);
	        this.notice_seen = source["notice_seen"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	

}

