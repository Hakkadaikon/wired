#!/bin/sh
# quic-interop-runner endpoint entrypoint (server role only).
# Contract: https://github.com/quic-interop/quic-interop-runner —
# the runner mounts /www (served files), /certs (cert.pem + priv.key),
# /logs (QLOGDIR target), and sets ROLE / TESTCASE / SSLKEYLOGFILE.
# Exit 127 declares an unsupported role or test case.
set -e

if [ "$ROLE" != "server" ]; then
  echo "wired is a server-only endpoint (ROLE=$ROLE unsupported)" >&2
  exit 127
fi

# http3 (ALPN h3) plus the HTTP/0.9 (hq-interop, see hq09.h) cases that need
# no per-testcase server mode: the plain transfers, the loss/corruption/
# latency scenarios (the server just has to survive them), chacha20 (cipher
# negotiated per the client's offer), keyupdate (server follows the
# client-initiated update), amplificationlimit (verifies the server's own
# anti-amplification gate), rebind-port/rebind-addr/connectionmigration
# (the server always follows a confirmed connection's peer address and
# drives the same PATH_CHALLENGE/PATH_RESPONSE round trip regardless of
# why the path changed), ecn (the server marks ECT(0) on send and reports
# received ECN counts in its 1-RTT ACKs), ipv6 (the socket is dual-stack
# AF_INET6), retry (RFC 9000 8.1.2 forced address validation via
# --force-retry), v2 (RFC 9369/9368: with --prefer-v2 the server moves a v1
# Initial whose version_information lists v2 to v2, and replies to a v2
# Initial directly in v2 -- no separate VN round trip), resumption (RFC
# 9846 4.3.11 PSK resumption: the server issues
# a NewSessionTicket on every confirmed connection and, given one back in a
# later ClientHello's pre_shared_key, opens it and derives the Handshake/
# 1-RTT keys through the PSK-branch key schedule -- no extra CLI flag, the
# demo server's fixed ticket_key is always set), zerortt (RFC 9846 4.3.10 /
# RFC 9001 4.6.1: every issued ticket also advertises early_data, and when a
# later ClientHello offers pre_shared_key + early_data together on a
# ticket's first use, the server derives 0-RTT keys and opens the 0-RTT
# packet; single-use replay of the same ticket's 0-RTT is refused, falling
# back to ordinary 1-RTT PSK resumption -- also no extra CLI flag), and the
# two throughput measurements.
RETRY=""
[ "$TESTCASE" = "retry" ] && RETRY="--force-retry"
# RFC 9000 9.6: advertise the sim's fixed server addresses as the
# preferred_address, so the client performs an active migration.
# RFC 9000 9.6: advertise this server at udp/4433 as the preferred_address;
# the SDK binds a second socket on that port and answers migrated clients
# from it (RFC 9000 9.6.2).
MIGRATE=""
[ "$TESTCASE" = "connectionmigration" ] && MIGRATE="--migrate-addr"
# RFC 9368 2.3: the compatible upgrade to v2 is opt-in. Every other testcase
# requires the server's Initial packets to stay in the client's version.
PREFER_V2=""
[ "$TESTCASE" = "v2" ] && PREFER_V2="--prefer-v2"

# SERVER_PARAMS=af_xdp (the runner hands its own SERVER_PARAMS to the
# server container): serve over AF_XDP on eth0 instead of a UDP socket, in
# generic mode (a veth has no native XDP). Loading the BPF filter needs a
# privileged container, which the runner's compose file does not grant by
# itself (the CI job adds it). The veth may hand over UDP checksums only
# partially filled in, so they are not verified.
XDP=""
if [ "${SERVER_PARAMS:-}" = "af_xdp" ]; then
  XDP="--ifindex $(cat /sys/class/net/eth0/ifindex) --skb-mode --skip-udp-csum"
fi

case "$TESTCASE" in
  http3 | handshake | transfer | retry) ;;
  longrtt | multiplexing | chacha20 | keyupdate | multiconnect) ;;
  blackhole | handshakeloss | transferloss) ;;
  handshakecorruption | transfercorruption | amplificationlimit) ;;
  rebind-port | rebind-addr | connectionmigration | ecn | ipv6 | v2) ;;
  goodput | crosstraffic | resumption | zerortt) ;;
  *)
    echo "unsupported test case: $TESTCASE" >&2
    exit 127
    ;;
esac

# Simulator routing + UDP checksum-offload disable: the base image's own
# entrypoint runs /setup.sh before serving, and replacing the entrypoint
# means we must run it ourselves or the sim's packets never reach us.
/setup.sh

QLOG=""
[ -n "$QLOGDIR" ] && QLOG="--qlog-file $QLOGDIR/server.sqlog"
KEYLOG=""
[ -n "$SSLKEYLOGFILE" ] && KEYLOG="--keylog-file $SSLKEYLOGFILE"

# The runner health-checks the endpoint before starting the client.
echo "wired interop server: testcase=$TESTCASE"

# --alpn-client-order: RFC 7301 3.2 lets the server pick by its own
# preference, but msquic offers [hq-interop, h3] and speaks hq-interop
# whatever is selected, so the interop server keeps the client's order.
# shellcheck disable=SC2086 # each optional flag is empty or "--flag value"
exec /wired/wired_server \
  --port 443 \
  --root /www \
  --cert /certs/cert.pem \
  --key /certs/priv.key \
  --alpn-client-order \
  $QLOG $KEYLOG $RETRY $MIGRATE $PREFER_V2 $XDP
