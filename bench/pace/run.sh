#!/bin/sh
# Compare builds of wired_server whose pacer differs, on one path with a
# shallow queue: picoquic downloads through a namespace that shapes the link.
# Needs root (network namespaces, tc) and docker.
#
#   sudo bench/pace/run.sh <dir of servers> <network> <repetition> <out dir>
#
# Each file in <dir of servers> is one variant, named after it. <network> is
# <Mbit/s>-<round trip, ms>-<packets the bottleneck's queue holds>. <out dir>
# gets results.jsonl, queue.txt, the output of every client and the qlog of a
# run that failed. No key log is written.
set -eu

SERVERS="$1"
NET="$2"
REP="$3"
OUT="$4"
HERE="$(dirname "$0")"
PICOQUIC=privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
CLI=mpcli
MID=mpmid
SRV=mpsrv
PORT=4433

PATHS="$(echo "$NET" | tr _- " :")"
VARIANTS="$(cd "$SERVERS" && echo *)"

BIG="${BIG:-20000000}"
LOADS="${LOADS:-big small live mix}"

WORK="$(mktemp -d)"
SRV_PID=""

cleanup() {
  for pid in $SRV_PID; do
    kill -KILL "$pid" 2>/dev/null || true
  done
  docker rm -f "$CLI" >/dev/null 2>&1 || true
  for ns in $CLI $MID $SRV; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

mid() { ip netns exec "$MID" "$@"; }

# The bottleneck, towards the client: netem alone, whose limit counts packets
# and which sends one after the other at the rate, so nothing hides a second
# queue (tbf would let a burst of its own through). It must not delay as well:
# packets on the way would count for the limit. The whole round trip is on the
# client's packets instead, with room for all of them.
bottleneck() { mid tc qdisc replace dev "$1" root netem rate "$2mbit" limit "$3"; }
delay() { mid tc qdisc replace dev "$1" root netem delay "$2ms" limit 20000; }

each_path() { # <function>: called with <index> <rate> <rtt> <queue>
  i=0
  for p in $PATHS; do
    i=$((i + 1))
    # shellcheck disable=SC2046 # the parts of a path are separate words
    "$1" "$i" $(echo "$p" | tr : ' ')
  done
}

# Server s$i -- (a$i, bridge, b$i) -- c$i client. The server's packets leave its
# device one by one, so the shaper behind it sees packets and not whole bursts.
build_path() {
  ip link add "s$1" netns "$SRV" type veth peer name "a$1" netns "$MID"
  ip link add "c$1" netns "$CLI" type veth peer name "b$1" netns "$MID"
  for d in "$SRV s$1" "$CLI c$1"; do
    ip netns exec "${d% *}" ethtool -K "${d#* }" \
      tx-udp-segmentation off gso off tso off >/dev/null
  done
  mid ip link add "br$1" type bridge
  for d in "a$1" "b$1"; do
    mid ip link set "$d" master "br$1"
    mid ip link set "$d" up
  done
  mid ip link set "br$1" up
  ip -n "$SRV" addr add "10.77.$1.1/24" dev "s$1"
  ip -n "$SRV" link set "s$1" up
  ip -n "$CLI" addr add "10.77.$1.2/24" dev "c$1"
  ip -n "$CLI" link set "c$1" up
}

# The state every run starts from: empty queues, link up, counters at 0.
reset_path() {
  ip -n "$CLI" link set "c$1" up
  mid tc qdisc del dev "a$1" root 2>/dev/null || true
  mid tc qdisc del dev "b$1" root 2>/dev/null || true
  delay "a$1" "$3"
  bottleneck "b$1" "$2" "$4"
}

# Proof that the queue is that short: 500 packets of 1228 bytes at once, sent by
# the server's namespace; the link sends a few while they arrive.
check_queue() {
  each_path reset_path
  ip netns exec "$SRV" python3 -I -c 'import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"", ("10.77.1.2", 9))  # the address is resolved first
time.sleep(0.2)
for _ in range(500):
    s.sendto(bytes(1200), ("10.77.1.2", 9))'
  sleep 0.2
  DROPS=0
  each_path count_drops
  echo "$NET: $DROPS of 500 packets dropped" | tee "$OUT/queue.txt"
  mid tc -s qdisc show dev b1 >>"$OUT/queue.txt"
  [ "$DROPS" -gt 100 ] && [ "$DROPS" -le $((500 - ${NET##*-})) ]
}

count_drops() {
  n="$(mid tc -s -j qdisc show dev "b$1" | jq '.[0].drops // 0')"
  DROPS=$((DROPS + n))
}

# 5 groups of 2 s.
live() {
  awk 'BEGIN { for (g = 0; g < 5; g++) for (t = 0; t < 3; t++)
    printf "%d:-:/live/%d/%d;", n++ * 4, t, g }'
}

scenario() {
  case "$1" in
  big) echo /big ;;
  small) awk 'BEGIN { for (i = 0; i < 200; i++) printf "%d:-:/small;", i * 4 }' ;;
  live) live ;;
  mix) echo "$(live)60:-:/big;" ;;
  esac
}

expected() {
  case "$1" in
  big) echo "$BIG" ;;
  small) echo 4000000 ;;
  live | mix) echo 0 ;; # the server's own log of the objects says it
  esac
}

run_one() { # <variant> <load>
  tag="$1-$2"
  dir="$WORK/pico/$tag"
  mkdir -p "$dir"
  each_path reset_path
  ip netns exec "$SRV" "$SERVERS/$1" --port "$PORT" --root "$WORK/www" \
    --cert "$WORK/leaf.pem" --key "$WORK/leaf.key" --max-streams 40 \
    --live-log "$WORK/$tag.live" >"$OUT/$tag.server.txt" 2>&1 &
  SRV_PID=$!
  sleep 0.5
  # -D: nothing is saved; the analysis checks that every byte arrived.
  docker exec -w "/w/$tag" "$CLI" timeout 100 /picoquic/picoquicdemo \
    -a hq-interop -n localhost -t /w/ca.pem -D -q "/w/$tag" -L \
    10.77.1.1 "$PORT" "$(scenario "$2")" >"$OUT/$tag.client.txt" 2>&1 ||
    true
  # The server's CPU time, in ticks of 10 ms.
  cpu="$(awk '{ print $14 + $15 }' "/proc/$SRV_PID/stat")"
  kill -TERM "$SRV_PID"
  wait "$SRV_PID" || echo "server ended with an error: $tag"
  SRV_PID=""
  DROPS=0
  each_path count_drops
  python3 -I "$HERE/analyse.py" one "$dir" "$OUT/$tag.client.txt" \
    "$WORK/$tag.live" "$(expected "$2")" "$DROPS" "$cpu" "$NET" "$REP" "$2" "$1" \
    >>"$OUT/results.jsonl"
  tail -n 1 "$OUT/results.jsonl"
  if ! tail -n 1 "$OUT/results.jsonl" | jq -e .ok >/dev/null; then
    gzip -c "$dir"/*.qlog >"$OUT/$tag.qlog.gz" || true
  fi
  for f in "$dir"/*.qlog; do
    : >"$f"
  done
}

# A CA and a certificate for localhost, which the client checks (-t). The keys
# stay in $WORK.
make_cert() {
  for k in ca leaf; do
    openssl ecparam -name prime256v1 -genkey -noout |
      openssl pkcs8 -topk8 -nocrypt -out "$WORK/$k.key"
  done
  openssl req -x509 -new -key "$WORK/ca.key" -subj /CN=pace-ca -days 7 \
    -addext basicConstraints=critical,CA:TRUE -out "$WORK/pico/ca.pem"
  openssl req -new -key "$WORK/leaf.key" -subj /CN=localhost \
    -out "$WORK/leaf.csr"
  printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' \
    >"$WORK/leaf.ext"
  openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/pico/ca.pem" \
    -CAkey "$WORK/ca.key" -CAcreateserial -days 7 -extfile "$WORK/leaf.ext" \
    -out "$WORK/leaf.pem" 2>/dev/null
}

mkdir -p "$OUT" "$WORK/www" "$WORK/pico"
chmod a+rx "$WORK" "$WORK/pico"
: >"$OUT/results.jsonl"
head -c "$BIG" /dev/urandom >"$WORK/www/big"
head -c 20000 /dev/urandom >"$WORK/www/small"
make_cert

docker run -d --name "$CLI" --network none -v "$WORK/pico:/w" \
  --entrypoint sleep "$PICOQUIC" 7200 >/dev/null
ip netns attach "$CLI" "$(docker inspect -f '{{.State.Pid}}' "$CLI")"
ip netns add "$MID"
ip netns add "$SRV"
for ns in $CLI $MID $SRV; do
  ip -n "$ns" link set lo up
done
each_path build_path
check_queue

# Every variant runs for every load; each repetition starts with another one.
total="$(echo "$VARIANTS" | wc -w)"
for load in $LOADS; do
  k=0
  while [ "$k" -lt "$total" ]; do
    v="$(echo "$VARIANTS" | cut -d ' ' -f $(((REP + k) % total + 1)))"
    run_one "$v" "$load"
    k=$((k + 1))
  done
done
chmod -R a+rX "$OUT"
