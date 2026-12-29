# word_list — a libc-free HTTP/3 server

A minimal HTTP/3 server built on the wired SDK: a static, freestanding
Linux binary (x86_64 or aarch64) on direct syscalls, no libc. By default it is a message-log
demo — `POST` appends the body to an in-memory log and echoes it back, `GET`
returns the whole log — and with `--root` it serves static files instead. The
SDK (`wired_srvdriver_run`) owns bind, handshake, HTTP/3, and the I/O drivers;
`wired_server.c` supplies only the application callback and CLI configuration.

## Build & run

```sh
cd examples/word_list
just run             # build + listen on 0.0.0.0:4433 (Ctrl-C to stop)
```

Other recipes: `just build` (binary only), `just build-debug` / `just run-debug`
(trace logging via `-DQUIC_DEBUG`), `just run-workers` (4 worker processes, one
pinned per core), `just run-xdp` (AF_XDP; root, needs `$IFINDEX`, `$IP`, and a
`cert.pem`/`key.pem` pair in the cwd — it passes `--cert`/`--key`).

## Verify

```sh
curl --http3-only --insecure https://<host>:4433/ -d 'hello'  # POST: echoes it
curl --http3-only --insecure https://<host>:4433/             # GET: whole log
```

A real `curl --http3` (quiche backend) on an external host has completed the
QUIC + TLS 1.3 handshake against this server and received `HTTP/3 200`.

## Options

| Flag | Default | Meaning |
|---|---|---|
| `--port N` | `4433` | UDP port |
| `--bind a.b.c.d` | `::` (dual-stack) | bind the listening sockets to this IPv4 address only; replies leave from it. A malformed address is a usage error |
| `--no-df` | off (DF set) | clear the IPv4 DF bit on the listening sockets and keep UDP payloads at most 1200 bytes (no PMTU probing); on a path with an MTU under 1228 bytes this relies on IP fragmentation, an opt-in RFC 9000 14 deviation for paths that silently drop large DF datagrams. A usage error with `--ifindex` |
| `--root DIR` | off | static file mode (absent: message-log demo) |
| `--index NAME` | `index.html` | index file for directory requests |
| `--access-log PATH` | off | one line per request: `METHOD PATH STATUS BYTES` |
| `--cert PATH` / `--key PATH` | self-signed | PEM certificate and key (below) |
| `--qlog-file PATH` / `--keylog-file PATH` | off | qlog / TLS key log output |
| `--cc-algo N` | `0` | congestion controller: 1 Cubic, 2 BBR, 3 NewReno; 0 or any other value is the default (Cubic) |
| `--max-data BYTES` | built-in | advertised `initial_max_data` (0 = built-in default) |
| `--max-paths N` | off | paths a client may use at a time (Multipath QUIC, RFC 10069), at most 4; 0 and 1 leave it off |
| `--path-policy N` | `0` | with `--max-paths`: 0 sends on the path with the lowest RTT and spills over, 1 stays on one path until it fails |
| `--max-streams N` | built-in | advertised `initial_max_streams_bidi` (0 = built-in default) |
| `--prefer-v2` | off | move a client that lists QUIC v2 in its Available Versions to v2 (RFC 9368 2.3); off keeps every connection in the client's own version |
| `--busy-poll 1` | off | spin the receive loop instead of blocking in `poll(2)` |
| `--pin-core N` | unpinned | pin the single-process server to CPU N |
| `--workers N [--pin-cores 1]` | — | N forked worker processes (`SO_REUSEPORT`) |
| `--cores a,b,c [--control-core N]` | — | worker threads pinned to those CPUs |
| `--ifindex N [--queue N --skb-mode --skip-udp-csum]` | — | AF_XDP driver (root; IPv4 and IPv6) |

`--workers` cannot combine with `--cores` or `--ifindex`, and `--pin-core`
cannot combine with `--workers` or `--cores` (they have their own pinning
flags); `--cores` plus `--ifindex` is AF_XDP multi-queue mode (worker *i*
serves NIC queue *i*). The drivers are covered in detail in
[docs/standards/setup.md](../../docs/standards/setup.md).

## Certificates

Without `--cert`/`--key` the server runs with a runtime self-signed ECDSA P-256
certificate. To drop in a real one, pass `--cert cert.pem --key key.pem`:
`cert.pem` is a fullchain PEM, leaf first, at most 2 certificates; the key is a
P-256 private key (SEC1 or unencrypted PKCS#8) — RSA and Ed25519 are not
supported. `SIGHUP` hot-reloads the pair from the same paths, except with
`--cores`, where it stops the server. A failing load makes the server die at
startup instead of silently falling back to self-signed.

## Limitations

- `SO_REUSEPORT`/RSS route packets by 4-tuple hash, which cannot follow QUIC
  connection migration: after a migration, packets can land on a worker that
  does not know the connection (`--workers` and `--cores` alike).
- The plain `--ifindex` driver expects a single-queue NIC; for a multi-queue
  NIC, add `--cores` with one CPU per queue.
- AF_XDP does not support MTU > 1500; on `veth` and similar interfaces, add
  `--skb-mode` (generic XDP).
- The AF_XDP driver verifies the IPv4 header and UDP checksums. A `veth`
  peer in the same host sends frames whose UDP checksum is left to offload
  (CHECKSUM_PARTIAL); add `--skip-udp-csum` there, or those frames are
  dropped.
- Virtual NICs such as `virtio_net` may fail to transmit under generic XDP —
  prefer the plain UDP driver there.
