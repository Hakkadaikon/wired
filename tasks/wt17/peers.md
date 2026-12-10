# Task 6 Step 1: which WebTransport peers carry the draft-17 codepoint

Scanned 2026-12-10. Source of every row: `tasks/wt17/run-log.md` (Step 1).
Digests are the repo digests of the local images (`docker images --digests`).

Method: `docker export` of each client image, scanned for the text forms
`20b8933b` / `548967227` and the byte patterns `3b 93 b8 20` (LE u32),
`20 b8 93 3b` (BE), `a0 b8 93 3b` (varint); jars unzipped; `objdump` on the
hits. The same scan for the draft-16 codepoint `0x2c7cf000` is the control.

| Client | Image | Digest | -17 (`0x20b8933b`) | What the scan found |
|---|---|---|---|---|
| webtransport-go | `martenseemann/webtransport-go-interop:latest` (2026-12-05) | `sha256:40294d517a27d626a205dacbf4929682058ec4c7c1bb11df427627d49a47f783` | no | -16 as LE u32 in the `client` and `server` binaries only |
| chrome | `martenseemann/chrome-webtransport-interop-runner` | `sha256:7a38233d250ecfc28022a3d2b3d40f2a075ea7e4b6e7f612a3445c2f24fc2a33` | no | -16 as LE u32 in `chrome-beta/chrome` only |
| firefox | `martenseemann/firefox-webtransport-interop-runner` | `sha256:8ec93fcd64e985f4b04fc019d0fd3edf8df4971df866e6cfb28a6fbfc9709347` | no | neither -16 nor -17; libxul has `cmp $0x2b603742` |
| flupke-webtransport | `peterdoornbosch/flupke-webtransport-interop` (2026-11-28) | `sha256:fc148da011679e0ac08067d14899bb9ca756f7fbd1fb3af3035ec8b038fbba5c` | no | -16 as BE in `WebTransportExtensionFactory.class` only |
| ngtcp2 | `ghcr.io/ngtcp2/ngtcp2-interop-webtransport:latest` (2026-11-22) | `sha256:af6f1d7402275b9a9da44e011c54146d6ba8400ca238c624d29e242897d6cdf8` | **yes** | `bsslwtclient` / `bsslwtserver`: `cmp $0x2c7cf000`, `cmp $0x20b8933b`, `movq $0x20b8933b`, `movq $0x2c7cf000` (speaks -17 and -16) |

Result: ngtcp2 is a draft-17 client, so decision (f) does not apply and
Step 4 was done.

- ngtcp2's client control-stream SETTINGS, captured from
  `~/.cache/wired-interop/quic-interop-runner/logs_2026-12-10T03:52:10/wired_ngtcp2/handshake/sim/trace_node_left.pcap`
  (1-RTT packet coalesced after the Handshake packet in frame 21, decrypted
  with the client's keys.log), carries both `a0b8933b 01` and `ac7cf000 01`.
- Pinned as `tests/app/wt17_peer_golden.h` +
  `test_srvrun_wth3_peer_settings_select_d17` (`tests/app/srvrun_wth3_test.c`).

Not scanned: the moq-interop-runner WebTransport clients (the brief's Step 1
names them; run-log.md has no scan for them). Open.
