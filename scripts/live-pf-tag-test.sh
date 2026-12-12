#!/bin/bash
# Phase 1's premise (docs/killswitch-vpn-app.md), on real pf: a `match ...
# tag` rule on the VPN app's own source port lets its packets past the kill
# switch's user-scoped block rules, while everything else of the user's that
# leaves the physical interface is still blocked. With WireGuard.app
# connected:
#
#   sudo bash scripts/live-pf-tag-test.sh
#
# It loads test rules into the anchor com.apple/rr_ks_test (macOS's pf.conf
# evaluates com.apple/*, so pf.conf isn't touched), turns pf on with a
# reference it releases, and flushes the anchor on the way out, Ctrl-C
# included. Step A cuts WireGuard for about 5 seconds on purpose: the control.
set -u
[[ $(id -u) -eq 0 ]] || { echo "run with sudo: sudo bash $0"; exit 1; }
[[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]] || { echo "run via sudo from your normal account"; exit 1; }

A=com.apple/rr_ks_test
TOKEN=
cleanup() {
  pfctl -a "$A" -F all >/dev/null 2>&1
  [[ -n "$TOKEN" ]] && pfctl -X "$TOKEN" >/dev/null 2>&1
  echo "  (test anchor flushed, pf reference released)"
}
trap cleanup EXIT
trap 'echo "  interrupted"; exit 130' INT TERM

PASS=0; FAIL=0
ck() { if [[ "$2" == "$3" ]]; then echo "  PASS: $1"; PASS=$((PASS+1)); else echo "  FAIL: $1 (got $2, want $3)"; FAIL=$((FAIL+1)); fi; }
tcp4() { curl -s -o /dev/null -m 5 "$@" https://1.1.1.1 && echo ok || echo blocked; }
as_user() { sudo -u "$SUDO_USER" curl -s -o /dev/null -m 5 "$@" https://1.1.1.1 && echo ok || echo blocked; }
# Packets counted by the test anchor's rules, one number per rule, in order.
counters() { pfctl -a "$A" -v -s rules 2>/dev/null | awk '/Packets:/{for(i=1;i<=NF;i++) if($i=="Packets:") printf "%s ", $(i+1)} END{print ""}'; }

echo "==== pf: does match/tag let the VPN app's own packets through? ===="
echo "-- 0. preflight"
pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || { echo "  pf.conf doesn't evaluate com.apple/* here; can't test this way"; exit 1; }
PHYS=$(netstat -rn -f inet | awk '$1=="default" && $NF ~ /^en[0-9]+$/ {print $NF; exit}')
[[ -n "$PHYS" ]] || { echo "  no physical default route (en*) found"; exit 1; }
VIA=$(route -n get 1.1.1.1 2>/dev/null | awk '/interface:/{print $2}')
[[ "$VIA" == utun* ]] || { echo "  1.1.1.1 goes via ${VIA:-nothing}: connect WireGuard first"; exit 1; }
WGPID=$(pgrep -f WireGuardNetworkExtension | head -1)
[[ -n "$WGPID" ]] || { echo "  WireGuard's network extension isn't running"; exit 1; }
PORT=$(netstat -anv -p udp | awk -v p="$WGPID" '$1=="udp4" && $(NF-9)==p {n=split($4,a,"."); print a[n]; exit}')
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "  couldn't find WireGuard's UDP port"; exit 1; }
echo "  physical: $PHYS | 1.1.1.1 via $VIA | WireGuard sends from UDP port $PORT (pid $WGPID)"
[[ "$(as_user)" == ok ]] || { echo "  no internet for your apps even now"; exit 1; }
TOKEN=$(pfctl -E 2>&1 | awk '/Token/{print $NF}')
[[ -n "$TOKEN" ]] || { echo "  couldn't turn pf on (pfctl -E)"; exit 1; }

USERS='user { 499 >< 65534 65534 >< 2147483646 }'
ALLOW='table <rr_ks_test_allow> persist { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 }'
# The kill switch's own carve-out: every port but the standard VPN ones.
UDPP='0:499 501:1193 1195:4499 4501:51819 51821:65535'
TCPP='0:1193 1195:65535'
blocks() {
  echo "block return out on $PHYS proto udp to ! <rr_ks_test_allow> port { $UDPP } $USERS $1"
  echo "block return out on $PHYS proto tcp to ! <rr_ks_test_allow> port { $TCPP } $USERS $1"
}

echo "-- A. today's rules (no tag): the control, WireGuard should be cut"
{ echo "$ALLOW"; blocks ""; } | pfctl -a "$A" -f - 2>&1 | grep -v "^$" | sed 's/^/  pfctl: /'
sleep 5
C=($(counters)); echo "  blocked packets: udp=${C[0]:-?} tcp=${C[1]:-?}"
[[ ${C[0]:-0} -gt 0 ]] && ck "control: WireGuard's packets are blocked without the tag" yes yes || ck "control: WireGuard's packets are blocked without the tag" no yes
pfctl -a "$A" -F rules >/dev/null 2>&1
echo "  (rules flushed; waiting 5 s for WireGuard to recover)"; sleep 5

echo "-- B. with the match/tag rule on WireGuard's port"
{ echo "$ALLOW"
  echo "match out on $PHYS proto udp from any port $PORT $USERS tag RR_KS_APP"
  blocks "! tagged RR_KS_APP"; } | pfctl -a "$A" -f - 2>&1 | grep -v "^$" | sed 's/^/  pfctl: /'
pfctl -a "$A" -s rules 2>/dev/null | sed 's/^/  rule: /'
sleep 8
U=$(as_user); D=$(as_user --interface "$PHYS")
C=($(counters)); echo "  packets: match=${C[0]:-?} block-udp=${C[1]:-?} block-tcp=${C[2]:-?}"
ck "the match rule saw WireGuard's packets" "$([[ ${C[0]:-0} -gt 0 ]] && echo yes || echo no)" yes
ck "no UDP blocked: WireGuard got through" "${C[1]:-x}" 0
ck "your apps reach the internet through WireGuard" "$U" ok
ck "your apps sent straight out $PHYS are still blocked" "$D" blocked
ck "and that was counted by the TCP block" "$([[ ${C[2]:-0} -gt 0 ]] && echo yes || echo no)" yes

echo "-- C. reload the anchor with the same rules: WireGuard keeps going"
{ echo "$ALLOW"
  echo "match out on $PHYS proto udp from any port $PORT $USERS tag RR_KS_APP"
  blocks "! tagged RR_KS_APP"; } | pfctl -a "$A" -f - >/dev/null 2>&1
sleep 5
C=($(counters))
ck "no UDP blocked after a reload" "${C[1]:-x}" 0
ck "your apps still reach the internet" "$(as_user)" ok

echo
echo "==== $PASS passed, $FAIL failed ===="
[[ $FAIL -eq 0 ]]
