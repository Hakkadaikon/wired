#!/bin/sh
# WebRTC through the AF_XDP driver: a veth pair, the server's end driven by
# AF_XDP in generic (SKB/copy) mode, a real browser in a network namespace on
# the other end. Voice, pictures and messages go both ways, over IPv4 and,
# where the kernel has it, over IPv6 (ULA, RFC 4193). Signalling goes over
# HTTP/3: the driver has no TCP. Needs root (veth, netns, BPF program load).
#
#   sudo scripts/xdp_webrtc.sh <wired_server> <probe> <record dir> [browser...]
#
# <wired_server>: examples/webrtc_interop/wired_server.
# <probe>: guide/probe built as a binary.
# <record dir>: gets one record per run (docs/verification/webrtc-runs/).
# browser: chrome, firefox (default: chrome). CHROME_PATH and FIREFOX_PATH
# name them. Needs node and examples/moqt_chat/e2e/node_modules.
set -eu

SERVER="$(realpath "$1")"
PROBE="$(realpath "$2")"
mkdir -p "$3"
OUT="$(realpath "$3")"
shift 3
[ "$#" -gt 0 ] || set -- chrome
RUNNER="$(dirname "$(realpath "$0")")/../examples/moqt_chat/e2e/run-rtc-peer.mjs"
NS=wiredrtc
SRV_IF=wrtc0
CLI_IF=wrtc1
SRV_IP=10.99.7.1
CLI_IP=10.99.7.2
SRV_IP6=fd00:99:7::1
CLI_IP6=fd00:99:7::2
PORT=4434
LOG="$(mktemp)"
SRV_PID=""

cleanup() {
  [ -z "$SRV_PID" ] || kill -KILL "$SRV_PID" 2>/dev/null || true
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$SRV_IF" 2>/dev/null || true
  rm -rf "/etc/netns/$NS" "$LOG"
}
trap cleanup EXIT
trap "exit 1" INT TERM

ip netns add "$NS"
ip link add "$SRV_IF" type veth peer name "$CLI_IF"
ip link set "$CLI_IF" netns "$NS"
ip addr add "$SRV_IP/24" dev "$SRV_IF"
ip link set "$SRV_IF" up
ip -n "$NS" addr add "$CLI_IP/24" dev "$CLI_IF"
ip -n "$NS" link set "$CLI_IF" up
ip -n "$NS" link set lo up
# Firefox offers the address its default route uses.
ip -n "$NS" route add default via "$SRV_IP"
FAMILIES=4
if [ -e /proc/net/if_inet6 ]; then
  FAMILIES="4 6"
  ip addr add "$SRV_IP6/64" dev "$SRV_IF" nodad
  ip -n "$NS" addr add "$CLI_IP6/64" dev "$CLI_IF" nodad
  ip -n "$NS" route add default via "$SRV_IP6"
else
  echo "no IPv6 in this kernel: IPv4 only"
fi
# veth leaves the UDP checksum to hardware that is not there; the server
# drops such a datagram (RFC 768). Fill it in on send.
ip netns exec "$NS" ethtool -K "$CLI_IF" tx off >/dev/null
# The demo certificate names localhost: in the namespace that is the server.
mkdir -p "/etc/netns/$NS"
echo "$SRV_IP localhost" >"/etc/netns/$NS/hosts"

serve() { # <address option> <address>
  "$SERVER" --port "$PORT" --ifindex "$(cat "/sys/class/net/$SRV_IF/ifindex")" \
    --skb-mode "$1" "$2" >"$LOG" 2>&1 &
  SRV_PID=$!
  sleep 1
  kill -0 "$SRV_PID" 2>/dev/null
}

# The kernel gives the queue of the server before this one back some time
# after that has exited; until then the open fails.
start_server() { # <address option> <address>
  for _ in 1 2 3 4 5; do
    if serve "$1" "$2"; then return; fi
  done
  echo "::error::the WebRTC endpoint exited at AF_XDP startup"
  cat "$LOG"
  exit 1
}

# SIGTERM makes the server print its XDP_STATISTICS; then it has to exit
# with 0.
stop_server() {
  rc=0
  # One that is gone already has its status and its log still to show.
  kill -TERM "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" || rc=$?
  SRV_PID=""
  grep '^[rt]x_' "$LOG" || true
  if [ "$rc" -ne 0 ]; then
    echo "::error::the WebRTC endpoint ended with status $rc"
    cat "$LOG"
    exit 1
  fi
}

run() { # <browser> <family>
  opt=--webrtc-ip srv=$SRV_IP cli=$CLI_IP
  [ "$2" = 4 ] || opt=--webrtc-ip6 srv=$SRV_IP6 cli=$CLI_IP6
  start_server "$opt" "$srv"
  bad=0
  ip netns exec "$NS" timeout 180 node "$RUNNER" --browser="$1" \
    --scene=plain,move,restart --endpoint="https://localhost:$PORT" \
    --h3-probe="$PROBE" --address="$cli" --label="xdp-ipv$2" \
    --out="$OUT" || bad=$?
  stop_server
  if [ "$bad" -ne 0 ]; then
    echo "::error::WebRTC with $1 over AF_XDP, IPv$2, failed"
    exit 1
  fi
}

for browser in "$@"; do
  for family in $FAMILIES; do
    run "$browser" "$family"
  done
done
echo "AF_XDP WebRTC: OK"
