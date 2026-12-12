package killswitch

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
)

// App is a VPN app whose own connection runs as the user's account, so the
// kill switch would cut it: choosing it carves its sockets' local ports out
// of the block (docs/killswitch-vpn-app.md). Paths are executable path
// prefixes on root-owned locations, so no other app can claim them.
type App struct {
	Key   string   `json:"key"`
	Name  string   `json:"name"`
	Paths []string `json:"-"`
}

// Apps is the catalog (macOS).
var Apps = []App{
	{Key: "wireguard", Name: "WireGuard", Paths: []string{"/Applications/WireGuard.app/"}},
	{Key: "windscribe", Name: "Windscribe", Paths: []string{"/Applications/Windscribe.app/", "/Library/PrivilegedHelperTools/com.windscribe.helper.macos"}},
	{Key: "nymvpn", Name: "NymVPN", Paths: []string{"/Applications/NymVPN.app/"}},
	{Key: "openvpn-connect", Name: "OpenVPN Connect", Paths: []string{"/Applications/OpenVPN Connect/", "/Library/Frameworks/OpenVPNConnect.framework/"}},
}

// AppByKey finds a catalog entry.
func AppByKey(key string) (App, bool) {
	for _, a := range Apps {
		if a.Key == key {
			return a, true
		}
	}
	return App{}, false
}

// InstalledApps lists the catalog entries present on this machine.
func InstalledApps() []App {
	var out []App
	for _, a := range Apps {
		if _, err := os.Stat(strings.TrimSuffix(a.Paths[0], "/")); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// owns reports whether an executable path belongs to the app.
func (a App) owns(path string) bool {
	for _, p := range a.Paths {
		if path == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(path, p)) {
			return true
		}
	}
	return false
}

// sock is one line of `netstat -anv`: protocol (udp/tcp), local port, pid.
type sock struct {
	udp  bool
	port int
	pid  int
}

// parseNetstat reads macOS `netstat -anv` output. The pid is the 10th field
// from the end: UDP lines have no state column, so counting from the front
// lands on different columns for UDP and TCP.
func parseNetstat(out []byte) []sock {
	var socks []sock
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 14 || !(strings.HasPrefix(f[0], "udp") || strings.HasPrefix(f[0], "tcp")) {
			continue
		}
		local := f[3]
		i := strings.LastIndexByte(local, '.')
		if i < 0 {
			continue
		}
		port, err1 := strconv.Atoi(local[i+1:])
		pid, err2 := strconv.Atoi(f[len(f)-10])
		if err1 != nil || err2 != nil || port <= 0 || port > 65535 || pid <= 0 {
			continue
		}
		socks = append(socks, sock{udp: strings.HasPrefix(f[0], "udp"), port: port, pid: pid})
	}
	return socks
}

// parsePS reads `ps -o pid=,comm=` output: pid → executable path (comm is the
// full path on macOS, from the kernel, not argv).
func parsePS(out []byte) map[int]string {
	paths := map[int]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		pidS, path, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok {
			continue
		}
		if pid, err := strconv.Atoi(pidS); err == nil {
			paths[pid] = strings.TrimSpace(path)
		}
	}
	return paths
}

// appPorts picks the app's sockets' local ports, sorted and deduped.
func appPorts(app App, socks []sock, paths map[int]string) (udp, tcp []int) {
	seenU, seenT := map[int]bool{}, map[int]bool{}
	for _, s := range socks {
		if !app.owns(paths[s.pid]) {
			continue
		}
		if s.udp && !seenU[s.port] {
			seenU[s.port] = true
			udp = append(udp, s.port)
		} else if !s.udp && !seenT[s.port] {
			seenT[s.port] = true
			tcp = append(tcp, s.port)
		}
	}
	sort.Ints(udp)
	sort.Ints(tcp)
	return udp, tcp
}

// AppPorts lists the local UDP and TCP ports of the app's open sockets
// (macOS). shortcut: polled with netstat and ps on each kill switch sync (3 s),
// so a reconnect's first packets can be blocked for up to that long; move to
// a kernel event source if that matters.
func AppPorts(ctx context.Context, app App) (udp, tcp []int, err error) {
	ns, err := runStdout(ctx, "netstat", "-anv", "-p", "udp")
	if err != nil {
		return nil, nil, err
	}
	nt, err := runStdout(ctx, "netstat", "-anv", "-p", "tcp")
	if err != nil {
		return nil, nil, err
	}
	socks := append(parseNetstat([]byte(ns)), parseNetstat([]byte(nt))...)
	pids := map[int]bool{}
	var list []string
	for _, s := range socks {
		if !pids[s.pid] {
			pids[s.pid] = true
			list = append(list, strconv.Itoa(s.pid))
		}
	}
	if len(list) == 0 {
		return nil, nil, nil
	}
	ps, err := runStdout(ctx, "ps", "-o", "pid=,comm=", "-p", strings.Join(list, ","))
	if err != nil && ps == "" {
		return nil, nil, err // ps exits 1 if a pid is gone; its output still counts
	}
	udp, tcp = appPorts(app, socks, parsePS([]byte(ps)))
	return udp, tcp, nil
}
