#!/bin/bash
# Phase 0 of docs/killswitch-vpn-app.md: with TODAY's kill switch, is a given
# VPN app cut, does the kill switch hold your apps' traffic while that VPN is
# down, and does the VPN come back by itself? Run once per VPN, connected:
#
#   sudo bash scripts/live-killswitch-vpn-test.sh wireguard
#   sudo bash scripts/live-killswitch-vpn-test.sh windscribe-wg
#   sudo bash scripts/live-killswitch-vpn-test.sh nym
#
# With a second argument, the kill switch first lets that VPN app's own
# connection out (`riftroute killswitch app <key>`; Phase 1), and the choice
# is cleared again on the way out:
#
#   sudo bash scripts/live-killswitch-vpn-test.sh wireguard wireguard
#
# It drives the INSTALLED daemon through ./bin/riftroute (make build first),
# asks you to disconnect and reconnect the VPN in its own app, and always
# turns the kill switch off again on the way out. It changes nothing else.
# Paste the RESULT block at the end back; it holds no addresses.
set -u

LABEL=${1:?usage: sudo bash $0 <vpn-label> [app-key], e.g. wireguard wireguard}
APP=${2:-}
[[ $(id -u) -eq 0 ]] || { echo "run with sudo: sudo bash $0 $LABEL"; exit 1; }
[[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]] || { echo "run via sudo from your normal account (SUDO_USER is needed)"; exit 1; }
cd "$(dirname "$0")/.." || exit 1
[[ -x ./bin/riftroute ]] || { echo "build first: make build"; exit 1; }

rr() { ./bin/riftroute --socket /var/run/riftroute.sock "$@"; }
# "ok <seconds>" or "blocked <seconds>"; bounded at 6 s.
tcp4() { local t; if t=$(curl -s -o /dev/null -m 6 -w '%{time_total}' https://1.1.1.1); then echo "ok $t"; else echo "blocked ${t:-6}"; fi; }
as_user() { sudo -u "$SUDO_USER" bash -c "$(declare -f tcp4); tcp4"; }
via() { route -n get 1.1.1.1 2>/dev/null | awk '/interface:/{print $2}'; }
is_tunnel() { case "$1" in utun*|ipsec*|ppp*|tun*|wg*) return 0 ;; esac; return 1; }
pause() { read -r -p "  >>> $1, then press Enter " _ </dev/tty; }
blocked_pkts() { pfctl -a riftroute_ks -v -s rules 2>/dev/null | awk '/Packets:/{for(i=1;i<=NF;i++) if($i=="Packets:") s+=$(i+1)} END{print s+0}'; }
ks() { rr killswitch status 2>&1 | head -1; }

# Sockets of VPN apps, with their owner: who pf will see as the sender.
# Addresses are left out; only the local port, the user and the program.
show_vpn_sockets() {
  # The pid is the 10th field from the end (UDP lines have no state column,
  # so counting from the front doesn't work).
  { netstat -anv -p udp 2>/dev/null; netstat -anv -p tcp 2>/dev/null; } |
  awk '$1 ~ /^(udp|tcp)/ {print $1, $4, $(NF-9)}' | sort -u |
  while read -r proto local pid; do
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    path=$(ps -o comm= -p "$pid" 2>/dev/null) || continue
    case "$path" in
      *WireGuard*|*[Ww]indscribe*|*[Nn]ym*|*OpenVPN*|*Tunnelblick*|*Mullvad*|*Proton*|*wireguard-go*)
        user=$(ps -o user= -p "$pid" 2>/dev/null)
        echo "  $proto port ${local##*.} user=$user $path" ;;
    esac
  done | sort -u
}

echo "==== kill switch vs. $LABEL (today's rules; fully reversible) ===="
echo "-- 0. preflight"
rr version 2>&1 | sed 's/^/  /'
[[ "$(ks)" == *off* ]] || { echo "  turn the kill switch off first: ./bin/riftroute killswitch off"; exit 1; }
trap 'rr killswitch off >/dev/null 2>&1; [[ -n "$APP" ]] && rr killswitch app none >/dev/null 2>&1; echo "  (kill switch turned off)"' EXIT
if [[ -n "$APP" ]]; then
  rr killswitch app "$APP" 2>&1 | sed 's/^/  > /'
  [[ ${PIPESTATUS[0]} -eq 0 ]] || { echo "  this daemon can't let a VPN app out: install this build's daemon first"; exit 1; }
fi
trap 'echo "  interrupted"; exit 130' INT TERM
V0=$(via)
is_tunnel "$V0" || { echo "  1.1.1.1 goes via ${V0:-nothing}, not a VPN: connect $LABEL first"; exit 1; }
U0=$(as_user)
echo "  1.1.1.1 via $V0 | your apps: $U0"
[[ $U0 == ok* ]] || { echo "  your apps can't reach the internet even now: fix that first"; exit 1; }
echo "  the VPN apps' sockets (who pf sees as the sender):"
SOCKS=$(show_vpn_sockets); echo "${SOCKS:-  (none found)}"

ON=no HOLD=n/a BACK=n/a STAYED=n/a
echo "-- 1. turn the kill switch on, with $LABEL connected"
OUT=$(rr killswitch on 2>&1); RC=$?
echo "$OUT" | sed 's/^/  > /'
if [[ $RC -ne 0 && "$OUT" == *"own connection"* ]]; then
  ON=refused
  echo "  => CUT: the kill switch refused; it would have cut $LABEL's own connection"
elif [[ $RC -ne 0 ]]; then
  ON=error
  echo "  => couldn't turn it on (above)"
else
  ON=yes
  echo "  (waiting 15 s: the daemon gives way if it keeps cutting the VPN)"; sleep 15
  B=$(blocked_pkts); S=$(ks); U1=$(as_user)
  echo "  status: $S | blocked packets: $B | your apps: $U1"
  if [[ "$S" == *off* ]]; then
    ON=gave-way; echo "  => CUT: it turned itself off, $LABEL's own packets were blocked"
  elif [[ $B -gt 0 ]]; then
    echo "  => blocked $B packets with $LABEL up: likely $LABEL's own (watch for it giving way)"
  else
    echo "  => not cut: $LABEL's packets aren't blocked"
  fi
fi

if [[ $ON == yes ]]; then
  echo "-- 2. disconnect $LABEL: are your apps held?"
  pause "Disconnect $LABEL in its app (leave the app running)"
  sleep 3
  V2=$(via); U2=$(as_user); R2=$(tcp4)
  echo "  1.1.1.1 via ${V2:-nothing} | your apps: $U2 | root: $R2"
  if is_tunnel "$V2"; then
    HOLD=vpn-still-up; echo "  => 1.1.1.1 still goes through $V2: $LABEL didn't disconnect (or another VPN carries it)"
  elif [[ $U2 == blocked* ]]; then
    HOLD=ok; echo "  => HELD: your apps were refused (${U2#blocked } s)"
  else
    HOLD=LEAK; echo "  => LEAK: your apps reached the internet with $LABEL down"
  fi

  echo "-- 3. reconnect $LABEL: does it come back with the kill switch on?"
  pause "Connect $LABEL again in its app"
  BACK=failed
  for _ in $(seq 1 45); do
    if is_tunnel "$(via)" && [[ $(as_user) == ok* ]]; then BACK=ok; break; fi
    sleep 2
  done
  S3=$(ks)
  [[ "$S3" == *off* ]] && STAYED=no || STAYED=yes
  echo "  back: $BACK | kill switch still on: $STAYED | blocked packets: $(blocked_pkts)"
  [[ $BACK == ok ]] && echo "  => $LABEL reconnected through the kill switch" || echo "  => $LABEL did NOT come back within 90 s with the kill switch on"
  echo "  the VPN apps' sockets now:"
  SOCKS3=$(show_vpn_sockets); echo "${SOCKS3:-  (none found)}"
fi

echo "-- 4. turn it off"
rr killswitch off 2>&1 | sed 's/^/  > /'
U4=$(as_user); echo "  your apps: $U4"

echo
echo "==== RESULT $LABEL ===="
echo "app=${APP:-none} on=$ON hold=$HOLD reconnect=$BACK stayed_on=$STAYED"
echo "sockets at start:"; echo "${SOCKS:-  (none found)}"
