#!/bin/sh
# Compare the path policies of the server (RFC 10069 5.5) on one network:
# picoquic downloads from wired_server through a namespace that shapes each
# path. Needs root (network namespaces, tc) and docker.
#
#   sudo bench/sched/run.sh <wired_server> <network> <repetition> <out dir>
#
# <out dir> gets results.jsonl, the output of every client and the qlog of a
# run that failed. No key log is written.
set -eu

SERVER="$1"
NET="$2"
REP="$3"
OUT="$4"
HERE="$(dirname "$0")"
PICOQUIC=privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
CLI=mpcli
MID=mpmid
SRV=mpsrv
PORT=4433

# One path per word, <Mbit/s>:<round trip, ms>:<loss towards the client, %>.
# BEST: the path the reference with one path uses. EVENT: what happens to path
# 1 (path ID 0) after the start, as "<what> <s, big> <s, small> <s, live>".
EVENT="none 0 0 0"
BEST=1
case "$NET" in
equal) PATHS="50:20:0 50:20:0" ;;
delay) PATHS="50:20:0 50:100:0" ;;
rate) PATHS="50:20:0 5:20:0" ;;
loss) PATHS="50:20:0 50:20:2" ;;
removed) PATHS="50:20:0 50:20:0" EVENT="down 2 0.2 2" BEST=2 ;;
silent) PATHS="10:50:0 10:60:0 10:80:0" EVENT="silent 2 0.5 2" BEST=2 ;;
*) echo "unknown network $NET" && exit 2 ;;
esac

# <name>:<value of --path-policy>
VARIANTS="single:0 rtt:0 failover:1 rate:2 even:3 redundant:4 affinity:5 ownack:6"
VARIANTS="${ONLY:-$VARIANTS}"
LOADS="${LOADS:-big small live}"

WORK="$(mktemp -d)"
SRV_PID=""
EVENT_PID=""

cleanup() {
  for pid in $SRV_PID $EVENT_PID; do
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

# shape <device> <Mbit/s> <delay, ms> <loss, %>: a fresh queue that holds the
# packets on the way and those of one round trip more (100 per Mbit/s and s).
shape() {
  limit=$(($2 * $3 * 3 / 10 + 50))
  mid tc qdisc replace dev "$1" root handle 1: netem \
    limit "$limit" delay "$3ms" rate "$2mbit" loss "$4%"
}

each_path() { # <function>: called with <index> <rate> <rtt> <loss>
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
  shape "a$1" 1000 "$(($3 / 2))" 0
  shape "b$1" "$2" "$(($3 / 2))" "$4"
}

count_drops() {
  n="$(mid tc -s -j qdisc show dev "b$1" | jq '.[0].drops // 0')"
  DROPS=$((DROPS + n))
}

event() { # <what> <after s>
  sleep "$2"
  case "$1" in
  down) ip -n "$CLI" link set c1 down ;;
  silent)
    mid tc qdisc change dev a1 root netem loss 100%
    mid tc qdisc change dev b1 root netem loss 100%
    ;;
  esac
}

# The client's arguments for further paths, from the addresses 10.77.2.2 on.
more_paths() {
  arg=""
  i=1
  for _ in ${PATHS#* }; do
    i=$((i + 1))
    ifi="$(ip -n "$CLI" -o link show "c$i" | cut -d: -f1)"
    arg="$arg${arg:+,}10.77.$i.2/$ifi/10.77.$i.1"
  done
  echo "-M -A $arg"
}

scenario() {
  case "$1" in
  big) echo /big ;;
  small) awk 'BEGIN { for (i = 0; i < 200; i++) printf "%d:-:/small;", i * 4 }' ;;
  live)
    awk 'BEGIN { for (g = 0; g < 10; g++) for (t = 0; t < 3; t++)
      printf "%d:-:/live/%d/%d;", n++ * 4, t, g }'
    ;;
  esac
}

expected() {
  case "$1" in
  big) echo 50000000 ;;
  small) echo 4000000 ;;
  live) echo 0 ;; # the server's own log of the objects says it
  esac
}

field() { # <n> <words>
  n="$1"
  shift
  eval "echo \"\${$n}\""
}

run_one() { # <name> <policy> <load>
  tag="$1-$3"
  dir="$WORK/pico/$tag"
  mkdir -p "$dir"
  each_path reset_path
  ip netns exec "$SRV" "$SERVER" --port "$PORT" --root "$WORK/www" \
    --cert "$WORK/leaf.pem" --key "$WORK/leaf.key" --max-streams 40 \
    --max-paths "$(echo "$PATHS" | wc -w)" --path-policy "$2" \
    --live-log "$WORK/$tag.live" >"$OUT/$tag.server.txt" 2>&1 &
  SRV_PID=$!
  sleep 0.5
  # shellcheck disable=SC2086 # EVENT is a list of words
  case "$3" in
  big) after="$(field 2 $EVENT)" ;;
  small) after="$(field 3 $EVENT)" ;;
  live) after="$(field 4 $EVENT)" ;;
  esac
  first=1
  multi="$(more_paths)"
  if [ "$1" = single ]; then
    first="$BEST"
    multi=""
  fi
  event "${EVENT%% *}" "$after" &
  EVENT_PID=$!
  # -D: nothing is saved; the analysis checks that every byte arrived.
  # shellcheck disable=SC2086 # several arguments
  docker exec -w "/w/$tag" "$CLI" timeout 100 /picoquic/picoquicdemo \
    $multi -a hq-interop -n localhost -t /w/ca.pem -D -q "/w/$tag" -L \
    "10.77.$first.1" "$PORT" "$(scenario "$3")" >"$OUT/$tag.client.txt" 2>&1 ||
    true
  wait "$EVENT_PID" || true
  EVENT_PID=""
  kill -TERM "$SRV_PID"
  wait "$SRV_PID" || echo "server ended with an error: $tag"
  SRV_PID=""
  DROPS=0
  each_path count_drops
  python3 -I "$HERE/analyse.py" one "$dir" "$OUT/$tag.client.txt" \
    "$WORK/$tag.live" "$(expected "$3")" "$DROPS" "$NET" "$REP" "$3" "$1" \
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
  openssl req -x509 -new -key "$WORK/ca.key" -subj /CN=sched-ca -days 7 \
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
head -c 50000000 /dev/urandom >"$WORK/www/big"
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

# Every variant runs for every load; each repetition starts with another one.
total="$(echo "$VARIANTS" | wc -w)"
for load in $LOADS; do
  k=0
  while [ "$k" -lt "$total" ]; do
    v="$(echo "$VARIANTS" | cut -d ' ' -f $(((REP + k) % total + 1)))"
    run_one "${v%:*}" "${v#*:}" "$load"
    k=$((k + 1))
  done
done
chmod -R a+rX "$OUT"
