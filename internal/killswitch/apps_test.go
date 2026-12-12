package killswitch

import (
	"slices"
	"strings"
	"testing"
)

// Real macOS `netstat -anv` lines (addresses replaced): UDP lines have no
// state column, TCP lines do, so the pid sits at a different index from the
// front.
const netstatSample = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat    pid   epid state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
udp4       0      0  *.63245                *.*                                           0            0  786896    9216  34264      0 00100 00000020 00000000000c80a8 00000000 00000800      1      0 000000
udp6       0      0  *.63245                *.*                                           0            0  786896    9216  34264      0 00100 00000020 00000000000c80a8 00000000 00000800      1      0 000000
udp4       0      0  *.5353                 *.*                                           0            0  786896    9216    517      0 00100 00000020 00000000000c80a8 00000000 00000800      1      0 000000
tcp4       0      0  10.0.0.1.55870         10.0.0.2.443           ESTABLISHED            0            0  131072  131072  40001      0 00104 00000204 00000000000c98df 00000001 04000800      2      0 000000
tcp6       0      0  fe80::c8ea:1315:.1024  fe80::9551:e6b2:.1024  SYN_SENT               0            0  131072  131072    517      0 00104 00000204 00000000000c98df 00000001 04000800      2      0 000000
`

const psSample = `    1 /sbin/launchd
  517 /usr/sbin/mDNSResponder
34264 /Applications/WireGuard.app/Contents/PlugIns/WireGuardNetworkExtension.appex/Contents/MacOS/WireGuardNetworkExtension
40001 /Applications/Windscribe.app/Contents/MacOS/Windscribe
`

func TestAppPortsFromNetstat(t *testing.T) {
	socks := parseNetstat([]byte(netstatSample))
	if len(socks) != 5 {
		t.Fatalf("parsed %d sockets, want 5: %+v", len(socks), socks)
	}
	paths := parsePS([]byte(psSample))
	wg, _ := AppByKey("wireguard")
	udp, tcp := appPorts(wg, socks, paths)
	if !slices.Equal(udp, []int{63245}) || len(tcp) != 0 {
		t.Errorf("wireguard: udp %v tcp %v, want [63245] []", udp, tcp)
	}
	ws, _ := AppByKey("windscribe")
	udp, tcp = appPorts(ws, socks, paths)
	if len(udp) != 0 || !slices.Equal(tcp, []int{55870}) {
		t.Errorf("windscribe: udp %v tcp %v, want [] [55870]", udp, tcp)
	}
	// A process that only borrows the name is not the app.
	fake := parsePS([]byte("34264 /Users/x/WireGuard.app/Contents/MacOS/WireGuard\n"))
	if udp, tcp := appPorts(wg, socks, fake); len(udp)+len(tcp) != 0 {
		t.Errorf("a look-alike path was taken for WireGuard: %v %v", udp, tcp)
	}
}

func TestPfRulesetCarvesAppPorts(t *testing.T) {
	cfg := Config{PhysIfaces: []string{"en0"}, AppUDP: []int{63245}}
	r := PfRuleset(cfg)
	if !strings.Contains(r, "proto udp from any port { 0:63244 63246:65535 } to ! <rr_ks_allow>") {
		t.Errorf("UDP rule doesn't leave out the app's port:\n%s", r)
	}
	if strings.Contains(r, "proto tcp from") {
		t.Errorf("TCP rule carved with no app TCP ports:\n%s", r)
	}
	if strings.Contains(r, "pass") {
		t.Errorf("the anchor must stay block-only:\n%s", r)
	}
	if strings.Contains(PfRuleset(Config{PhysIfaces: []string{"en0"}}), " from any port") {
		t.Error("no app chosen: the rules must be today's")
	}
	if cfg.Equal(Config{PhysIfaces: []string{"en0"}}) {
		t.Error("Equal ignores the app's ports: a new port would never be re-rendered")
	}
}
