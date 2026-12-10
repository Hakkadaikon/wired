# Task 6 run log (WT draft-17 interop re-run), 2026-12-10

- wired HEAD 0927b2dda; `just ninja examples/webtransport_interop/wired_server`
  sha256(wired_server) = 84c2c29271c378208d0e487f880d76e66334ba02f7ad384179d13568af0f026c
  (contains LE u32 3b93b820 and 00f07c2c, i.e. both -17 and -16 codepoints)
- image wired-interop-wt = sha256:df3af943e91e1dc22f4c6957a1bf6aab2a8b1a12861f16d5760617879432d77a
- runner: ~/.cache/wired-interop/quic-interop-runner (same as the 2026-11-17 local runs)

## Step 1 scan (docker export | scratchpad/scan.py; jars unzipped; objdump on hits)
- webtransport-go sha256:40294d51... (2026-12-05): -16 LE only (client, server). no -17.
- chrome sha256:7a38233d... : -16 LE in chrome-beta/chrome. no -17.
- firefox sha256:8ec93fcd... : neither; libxul `cmp $0x2b603742` (draft-07 ENABLE_WEBTRANSPORT).
- flupke sha256:fc148da0... : -16 BE in WebTransportExtensionFactory.class only.
- ngtcp2 sha256:af6f1d74... (2026-11-22): bsslwtclient/server: `cmp $0x2c7cf000`, `cmp $0x20b8933b`,
  `movq $0x20b8933b`, `movq $0x2c7cf000` -> speaks -17 (and -16).

## Step 2 WT (one run.py invocation per case; verdicts in tasks/wt17/verdicts.tsv)
- webtransport-go 7/7, ngtcp2 7/7, firefox 6/7 (H: negotiated protocol None, same as baseline),
  chrome 0/7 (ChromeDriver 146 vs Chrome 151, same as baseline)
- flupke 5/7 on the first pass: UR ✕ logs_2026-12-10T03:55:08 (missing 2 of 5 files, client IdleTimeout),
  US ✕ logs_2026-12-10T03:55:57 (missing envious-huge-queen). Re-runs 3x each all ✓
  (UR 03:57:50/03:58:28/03:59:03, US 03:58:07/03:58:46/03:59:20). flupke image is newer than baseline (2026-11-28).

## Step 3
- webtransport-go client qlog logs_2026-12-10T03:50:30/wired_webtransport-go/handshake/client/qlog/31e71858e240c13bd365.sqlog:
  parsed server SETTINGS carry 0x20b8933b=1 and 0x2c7cf000=1 (also 0x2b603742, 0xc671706a); handshake ✓.

## Step 4 (ngtcp2 is a -17 client)
- client control stream: 1-RTT pkn 1890633219 coalesced after the Handshake packet in sim/trace_node_left.pcap frame 21
  (tshark shows it as padding); decrypted with scratchpad/dec1rtt.py + client keys.log:
  00042e06ffffffffffffffff0150000740643301a0b8933b01ac7cf0000194e9cd2901c0000000c671706a01ab60374201
- tests/app/wt17_peer_golden.h + test_srvrun_wth3_peer_settings_select_d17 (in srvrun_wth3_test.c, already wired).
  just test-fast green; mutating 0x3b->0x3c in the -17 id makes it FAIL at the wt_draft check (restored).

## Step 2 MoQT over WT (make interop-relay RELAY=wired; relay image from HEAD sha256:f5cdacab...)
- HEAD: 7/14 results/2026-12-10_131339 (fail: moq-rs-draft-18, moqx, moxygen, xquic-draft-18, moqtopus, moq-playa, quic-zig)
- baseline commit ed23f1470 relay, same client images: 8/14 results/2026-12-10_131733
  (fail: moqx, moxygen, xquic-draft-18, moqtopus, moq-playa, quic-zig) -> those 6 are not from the -17 change.
- moq-rs-draft-18 on HEAD re-run 2x PASS (results/2026-12-10_132018, 132039); the first run failed
  with "server refused to accept a new connection" from test 5 on.
- quic-zig on HEAD re-run 2x: only test 9 fails (= baseline) (132115, 132132); first run also had
  test 13 data-two-subgroups-eog "could not open a data stream: StreamLimitError" once.

## Recorded after the fact (2026-12-11)
- Two runs were not logged at the time: results/2026-12-10_131632 and results/2026-12-10_131716,
  moxygen alone, both fail (exit_code 2). Relay image unknown.
  131632: 1 not ok (test 6 publish-namespace-multi-publisher-retention).
  131716: 2 not ok (test 6, test 7 subscribe-before-announce).
- Relay-side `conn refused: table full` (src/app/http3/server/srvrun/srvrun_ghost.c), counted with
  `grep -c` on each <client>_to_wired_docker.log:
  - HEAD 131339: moqx 2, moxygen 2, moq-playa 4, quic-zig 1, moq-rs-draft-18 14
  - ed23f1470 131733: moqx 2, moxygen 2, moq-playa 4, quic-zig 1, moq-rs-draft-18 0
  - 131632: moxygen 2; 131716: moxygen 3; 132115 and 132132: quic-zig 1 each; 132018 and 132039: 0
  - passing clients: 0 in both full runs
- Client side: moqx / moxygen "Server busy", moq-rs-draft-18 "the server refused to accept a new
  connection", quic-zig "connection closed before SETUP: transport error 0x2".
- So the moq-rs-draft-18 result is: failed once with 14 refusals, passed on 2 re-runs. Open on the
  wired side: why the connection table fills up. Why the 2026-11-17 CI run passed 12/14 is not
  determined (client image digests of that run were not recorded).
