#!/bin/sh
# AF_XDP smoke test without a NIC: a veth pair, the server's end driven by
# AF_XDP in generic (SKB/copy) mode, a quic-go HTTP/3 client in a network
# namespace on the other end sending one request over IPv4 and one over
# IPv6. Then picoquic downloads a file over two paths, from two addresses on
# that end (RFC 10069). Needs root (veth, netns, BPF program load) and docker.
#
#   sudo scripts/xdp_smoke.sh <wired_server> <probe> <log dir>
#
# <wired_server>: examples/word_list/wired_server (POST echoes the body).
# <probe>: guide/probe built as a binary.
# <log dir>: gets the logs of the download, no keys.
set -eu

SERVER="$1"
PROBE="$2"
OUT="$3"
PICOQUIC=privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
NS=wiredxdp
SRV_IF=wxdp0
CLI_IF=wxdp1
SRV_IP=10.99.0.1
CLI_IP=10.99.0.2
CLI_IP_B=10.99.0.3
SRV_IP6=fd00:99::1
CLI_IP6=fd00:99::2
PORT=4433
WORK="$(mktemp -d)"
LOG="$WORK/server.log"
SRV_PID=""

cleanup() {
  if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
    kill -KILL "$SRV_PID" 2>/dev/null || true
  fi
  ip netns del "$NS" 2>/dev/null || true
  docker rm -f "$NS" >/dev/null 2>&1 || true
  ip link del "$SRV_IF" 2>/dev/null || true
  rm -rf "/etc/netns/$NS"
  rm -rf "$WORK"
}
trap cleanup EXIT

show_log() {
  echo "=== server output ==="
  cat "$LOG"
}

mkdir -p "$OUT" "$WORK/www" "$WORK/pico/dl"
# The namespace is that of a container with picoquic in it. IPv6 is asked for,
# since docker's settings decide whether a container has it.
docker run -d --name "$NS" --network none -v "$WORK/pico:/w" -w /w \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --entrypoint sleep "$PICOQUIC" 600 >/dev/null
ip netns attach "$NS" "$(docker inspect -f '{{.State.Pid}}' "$NS")"
ip link add "$SRV_IF" type veth peer name "$CLI_IF"
ip link set "$CLI_IF" netns "$NS"
# The server end keeps its addresses: the BPF program passes everything but
# UDP to $PORT, so the kernel still answers the client's ARP and IPv6
# neighbour solicitations. nodad: usable at once, no duplicate detection.
ip addr add "$SRV_IP/24" dev "$SRV_IF"
ip addr add "$SRV_IP6/64" dev "$SRV_IF" nodad
ip link set "$SRV_IF" up
ip -n "$NS" addr add "$CLI_IP/24" dev "$CLI_IF"
ip -n "$NS" addr add "$CLI_IP6/64" dev "$CLI_IF" nodad
ip -n "$NS" link set "$CLI_IF" up
ip -n "$NS" link set lo up
# veth offloads the UDP checksum, so the frame reaching XDP carries only a
# partial one and the server's RFC 768 check drops it. Fill it in on send.
ip netns exec "$NS" ethtool -K "$CLI_IF" tx off >/dev/null
# The demo certificate names only localhost and 127.0.0.1, so a request to
# the bare server IPv4 address gets 421. Inside the namespace (ip netns exec
# binds /etc/netns/$NS/hosts over /etc/hosts), localhost is the server. The
# certificate has no IPv6 iPAddress SAN either, so the IPv6 literal request
# is answered 421 (RFC 9110 7.4): any HTTP/3 reply proves the IPv6 path.
mkdir -p "/etc/netns/$NS"
echo "$SRV_IP localhost" >"/etc/netns/$NS/hosts"
IFINDEX="$(cat "/sys/class/net/$SRV_IF/ifindex")"

start_server() { # [more options]
  "$SERVER" --ifindex "$IFINDEX" --port "$PORT" --skb-mode "$@" \
    >"$LOG" 2>&1 &
  SRV_PID=$!
  sleep 1
  if ! kill -0 "$SRV_PID" 2>/dev/null; then
    echo "::error::wired_server exited at AF_XDP startup"
    show_log
    exit 1
  fi
}

# SIGTERM makes the server print its XDP_STATISTICS before exiting. The test
# fails if the exit status is not 0: it crashed, also before this, or had to be
# killed after 15 s.
stop_server() {
  kill -TERM "$SRV_PID" 2>/dev/null || true
  i=0
  while kill -0 "$SRV_PID" 2>/dev/null && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  kill -KILL "$SRV_PID" 2>/dev/null || true
  srv_rc=0
  wait "$SRV_PID" || srv_rc=$?
  SRV_PID=""
  show_log
  if [ "$srv_rc" -ne 0 ]; then
    echo "::error::the server crashed or did not stop (exit status $srv_rc)"
    exit 1
  fi
}

start_server

# Up to three tries; the try that succeeded is printed so the rate stays
# visible in the logs. A server CID without the routing byte used to send
# about one connection in four to an empty XSKMAP slot (srvrun_issue_cid);
# a first-try failure now is a new finding.
request() { # <authority> <body text> <expected status> [expected body]
  printf '%s' "$2" >"$WORK/body"
  try=1
  until ip netns exec "$NS" timeout 20 "$PROBE" h3req "$1" \
    POST / --body-file "$WORK/body" >"$WORK/out" 2>&1; do
    echo "::warning::AF_XDP request to $1 try $try failed"
    cat "$WORK/out"
    if [ "$try" -ge 3 ]; then
      echo "::error::HTTP/3 request to $1 over the AF_XDP path failed"
      show_log
      exit 1
    fi
    try=$((try + 1))
    sleep 1
  done
  echo "AF_XDP request to $1 answered on try $try"
  cat "$WORK/out"
  if ! grep -q "^status $3\$" "$WORK/out" ||
    ! grep -q "^${4:-$2}\$" "$WORK/out"; then
    echo "::error::unexpected reply from $1 over the AF_XDP path"
    show_log
    exit 1
  fi
}

request "localhost:$PORT" 'hello over af_xdp' 200
request "[$SRV_IP6]:$PORT" 'hello over af_xdp ipv6' 421 'Error'

stop_server

# Two paths, from two addresses of the client to the one of the server.
ip -n "$NS" addr add "$CLI_IP_B/24" dev "$CLI_IF"
CLI_IFINDEX="$(ip -n "$NS" -o link show "$CLI_IF" | cut -d: -f1)"
head -c 20000000 /dev/urandom >"$WORK/www/f20m"
LOG="$OUT/server.log"
start_server --max-paths 2 --root "$WORK/www"
rc=0
# -L: log every packet, not only the first ones.
docker exec "$NS" timeout 60 /picoquic/picoquicdemo \
  -M -A "$CLI_IP_B/$CLI_IFINDEX/$SRV_IP" -a hq-interop -n localhost \
  -o /w/dl -q /w -L "$SRV_IP" "$PORT" /f20m >"$OUT/picoquic.log" 2>&1 || rc=$?
cp "$WORK"/pico/*.client.qlog "$OUT/" || true
chmod -R a+rX "$OUT"
tail -n 20 "$OUT/picoquic.log"
stop_server
# picoquicdemo may print a failure and exit with 0.
if [ "$rc" -ne 0 ] ||
  ! grep -q '^Client exit with code = 0$' "$OUT/picoquic.log" ||
  ! cmp "$WORK/www/f20m" "$WORK/pico/dl/f20m"; then
  echo "::error::download over two paths failed (picoquic's exit status: $rc)"
  exit 1
fi
set -- "$OUT"/*.client.qlog
if [ "$#" -ne 1 ] || [ ! -s "$1" ]; then
  echo "::error::expected one qlog of the client, found: $*"
  exit 1
fi
# picoquic's own log decides: what the server offered, the bytes received on
# each path, packets it could not open and errors that closed the connection.
SUMMARY="$(jq -c '[.traces[].events[]] | {
  max_path_id: (map(select(.[3] == "parameters_set" and .[4].owner == "remote")
    | .[4].initial_max_path_id) | map(values) | first),
  bytes: (map(select(.[3] == "datagram_received"))
    | [0, 1] as $ids | . as $rx | $ids | map(. as $id
    | $rx | map(select(.[1] == $id) | .[4].byte_length) | add // 0)),
  dropped: (map(select(.[3] == "packet_dropped") | .[4]) | unique),
  close: (map(.[4].frames? // [] | .[]
    | select(.frame_type | test("connection_close|application_close"))) | unique)
}' "$1")"
echo "two paths: $SUMMARY"
if ! printf '%s' "$SUMMARY" | jq -e '
  .max_path_id == 1 and all(.dropped[]; tostring | test("decrypt") | not)
  and all(.close[]; .error_code == 0)
  and (.bytes | add > 0 and min * 10 >= add)' >/dev/null; then
  echo "::error::picoquic's log does not show two working paths"
  exit 1
fi
echo "AF_XDP smoke: OK"
