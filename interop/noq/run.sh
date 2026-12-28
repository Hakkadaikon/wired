#!/bin/sh
# Multipath runs of the wired server against noq, over two veth links to a
# network namespace. Needs root.
#
#   sudo interop/noq/run.sh <wired_server> <mp> <log directory>
#
# <mp>: interop/noq/mp.rs, built as an example in the noq source tree.
# No key log is written on either side.
# shellcheck disable=SC2016,SC2329 # functions run by check, a command for eval
set -eu

SERVER="$1"
MP="$2"
LOGS="$3"
NS=wirednoq
WORK="$(mktemp -d)"
FAILED=0
SRV_PID=""
CAP_PIDS=""

stop() {
  # shellcheck disable=SC2086 # a list of process IDs
  kill $SRV_PID $CAP_PIDS 2>/dev/null || true
  wait 2>/dev/null || true
  SRV_PID=""
  CAP_PIDS=""
}
cleanup() {
  stop
  chmod -R a+rX "$LOGS" || true # root wrote it, the upload step is not root
  ip netns del "$NS" 2>/dev/null || true
  ip link del wnoqs1 2>/dev/null || true
  ip link del wnoqs2 2>/dev/null || true
}
trap cleanup EXIT

link_up() {
  ip netns add "$NS"
  for i in 1 2; do
    ip link add "wnoqs$i" type veth peer name "wnoqc$i"
    ip link set "wnoqc$i" netns "$NS"
    ip addr add "10.99.$i.10/24" dev "wnoqs$i"
    ip link set "wnoqs$i" up
    ip -n "$NS" addr add "10.99.$i.20/24" dev "wnoqc$i"
    ip -n "$NS" link set "wnoqc$i" up
    tc qdisc add dev "wnoqs$i" root netem delay 10ms rate 20mbit limit 1000
    ip netns exec "$NS" tc qdisc add dev "wnoqc$i" root netem delay 10ms
  done
}

check() { # <what> <command...>
  what="$1"
  shift
  if "$@"; then
    echo "pass: $what"
  else
    echo "FAIL: $what"
    FAILED=1
  fi
}

# The bytes the server sent on link $1 (UDP payload), and what noq counted.
captured() { tcpdump -Z root -nr "$D/link$1.pcap" 'udp src port 4433' 2>/dev/null |
  awk '{s += $NF} END {print s + 0}'; }
counted() { awk -v p="$1" '$1 == "path" && $2 == p && $3 == "rx_bytes" {print $4}' "$D/client.out"; }

# Not more than captured, and at most 2% less: what was under way when the
# client closed or a link went down never reached it.
agree() { # <path>
  c="$(captured $(($1 + 1)))"
  n="$(counted "$1")"
  echo "  path $1: captured $c, counted ${n:-none}"
  [ -n "$n" ] && [ "$n" -gt 0 ] && [ "$n" -le "$c" ] && [ $((n * 100)) -ge $((c * 98)) ]
}
tenth() { [ "$(captured 1)" -gt 0 ] && [ "$(($(captured 2) * 10))" -ge "$(captured 1)" ] &&
  [ "$(($(captured 1) * 10))" -ge "$(captured 2)" ]; }
frames() { grep -Eq "^path $1 frames_$2 .*[ {]$3: [1-9]" "$D/client.out"; }
offered() { grep -hq '"initial_max_path_id": *3' "$D"/qlog/*; }
readable() { ! grep -q 'failed to authenticate packet' "$D/client.err"; }
clean_close() { grep -q '^closed Some(LocallyClosed)' "$D/client.out"; }
abandoned() { grep -q 'event .*Abandoned.*(0)' "$D/client.out"; }

run() { # <name> <second path or -> <event> <file> [command after 1.5 s]
  D="$LOGS/$1"
  mkdir -p "$D/qlog"
  echo "== $1"
  "$SERVER" --port 4433 --root "$WORK/www" --cert "$WORK/cert.pem" \
    --key "$WORK/key.pem" --max-paths 4 --qlog-file "$D/server.sqlog" \
    >"$D/server.out" 2>&1 &
  SRV_PID=$!
  for i in 1 2; do
    tcpdump --immediate-mode -Z root -U -s 60 -i "wnoqs$i" \
      -w "$D/link$i.pcap" udp 2>/dev/null &
    CAP_PIDS="$CAP_PIDS $!"
  done
  sleep 1
  if [ -n "${5:-}" ]; then
    (sleep 1.5 && eval "$5") &
  fi
  code=0
  RUST_LOG=noq_proto=debug ip netns exec "$NS" timeout 90 "$MP" \
    10.99.1.10:4433 "$2" "$3" "$4" "$D/file" "$D/qlog" "$WORK/ca.der" \
    >"$D/client.out" 2>"$D/client.err" || code=$?
  sleep 1
  stop
  echo "client exit $code" | tee -a "$D/client.out"
  check "client exit code 0" [ "$code" = 0 ]
  check "file identical" cmp "$D/file" "$WORK/www$4"
  : >"$D/file"
  check "server offered initial_max_path_id 3" offered
  check "every packet could be opened" readable
  check "closed without an error" clean_close
}

mkdir -p "$WORK/www" "$LOGS"
head -c 20000000 /dev/urandom >"$WORK/www/f20m"
# A CA for this run and the server's certificate from it: rustls takes no CA
# certificate as the server's own. The keys stay in $WORK.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=noq run CA" -keyout "$WORK/ca.key" -out "$WORK/ca.pem"
openssl x509 -in "$WORK/ca.pem" -outform DER -out "$WORK/ca.der"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -keyout "$WORK/key.pem" -out "$WORK/leaf.csr"
printf '%s\n' basicConstraints=critical,CA:FALSE \
  subjectAltName=DNS:localhost extendedKeyUsage=serverAuth >"$WORK/leaf.ext"
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
  -CAcreateserial -days 2 -extfile "$WORK/leaf.ext" -out "$WORK/cert.pem"
link_up
P1=10.99.2.10:4433,10.99.2.20

# A: one path. PATH_ACK and PATH_NEW_CONNECTION_ID in both directions.
run a - none /f20m
check "path 0 as captured" agree 0
for d in rx tx; do
  check "PATH_ACK $d" frames 0 "$d" PATH_ACK
  check "PATH_NEW_CONNECTION_ID $d" frames 0 "$d" PATH_NEW_CONNECTION_ID
done

# B: two paths, each with a tenth of the bytes or more.
run b "$P1" none /f20m
check "path 0 as captured" agree 0
check "path 1 as captured" agree 1
check "both paths carry data" tenth

# B again, with 1% loss on the second link and a key update.
tc qdisc change dev wnoqs2 root netem delay 10ms rate 20mbit limit 1000 loss 1%
run b-loss-keyupdate "$P1" keyupdate /f20m
check "path 0 as captured" agree 0
check "path 1 as captured" agree 1
tc qdisc change dev wnoqs2 root netem delay 10ms rate 20mbit limit 1000 loss 0%

# The client abandons path 0 (picoquicdemo has no option for this).
run abandon "$P1" close0 /f20m
check "path 0 abandoned" abandoned
check "path 1 as captured" agree 1

# C: the first link goes down; the rest arrives on the second. Last run:
# the link stays down.
run c "$P1" none /f20m 'ip -n $NS link set wnoqc1 down'
check "path 0 abandoned" abandoned
check "path 1 as captured" agree 1

exit "$FAILED"
