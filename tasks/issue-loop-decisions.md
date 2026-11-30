# Issue loop: decisions log

Started 2026-11-29. The user asked to work open issues in priority order with an
agent loop (Opus 5.5 coders, Fable 5.2 reviewers), and from 2026-11-30 to take
the recommended option on any open question without asking, recording each
decision here.

Format: date, issue, decision, why, who (user / coordinator).

## Order

- 2026-11-29, all: no priority labels exist. Order chosen: bugs by impact
  (#335, #334, #336, #338, #342, then follow-ups #343, #345), #312, then
  protocol enhancements (#333, #295, #294, #297, #298, #337), X.509 / cleanup
  (#305, #344, #306, #300, #346), docs and tooling (#324–#328, #331, #332,
  #339), interop (#316–#322), large features (#340, #341) last. Coordinator.

## Decisions

- 2026-11-29, #334 review: grow cwnd for non-stream packets filed separately
  as #343. Coordinator.
- 2026-11-29, #343 review: HyStart++/ECN from the record and loss-before-growth
  order filed as #345. Coordinator.
- 2026-11-29, #345: BBR has no recovery period, so cc_on_loss is a no-op for
  BBR (matches cc_on_persistent). Side effect: BBR ignores ECN-CE. Coordinator.
- 2026-11-29, #338: explicit DEFAULT v1 (`a0 03 02 01 00`) stays accepted, as
  common implementations do. Coordinator.
- 2026-11-29, #338 review: duplicate TBSCertificate parser filed as #344.
  Coordinator.
- 2026-11-29, #297 review: per-path/CID spin re-draw filed as #346; the
  spin rows went to [~] until #346 added the init/move tests. Coordinator.
- 2026-11-29, #298: keep ceiling-first probing (the issue asks for it; a path
  that carries the ceiling converges in one probe); record that paths below
  ~1388 take up to 9 probes. Coordinator.
- 2026-11-29, #337: CC_ALGO_NEWRENO renumbered 0 -> 3 so 0 means unset;
  unknown values fall back to the build default; public names
  WIRED_CC_ALGO_*. Coordinator.
- 2026-11-29, #305: try every same-name anchor (AKI/SKI match first) instead
  of one; key ids rank, never exclude (RFC 4158 3.5.12). Coordinator.
- 2026-11-30, name constraints: a weakness found during #328 review
  (excludedSubtrees comparison) was fixed before any public text described it
  (05b45b481); no advisory. User chose "fix then commit".
- 2026-11-30, remaining issues: run interop issues one at a time, lightest
  first (#321, then #320), watching disk; #340/#341 discussed later. User
  chose the recommended option.
- 2026-11-30, process: from now on take the recommended option on open
  questions without asking; log here. User.
- 2026-11-30, #321: committed the ngtcp2/picoquic migration runs and the
  pinned ngtcp2 trace; issue left open (commented) for Retire Prior To, CID
  exhaustion, old-address discard and zero-length CIDs, which no runner
  client exercises. Logs stay outside the repo (~/.cache/wired-interop/),
  as for earlier rows. Coordinator.
- 2026-11-30, #320: 8446-099 -> [x] on the ngtcp2 AES-256-only run (all ✓)
  plus the pinned CH / client Finished test; the driver's own ECDHE key
  schedule is not replayed (server randomness), covered by the run and
  test_suitehash. Coordinator.
- 2026-11-30, #322: the interop image cannot enable client auth, so a
  hand-run harness (tasks/i322-cauth/, not committed: its .py/.sh would be
  linted by CI and its pki holds keys) produced the captures; the committed
  evidence is test_srvcauth_ngtcp2_trace. The ngtcp2 image digest was not
  recorded. Coordinator.
- 2026-11-30, #319: 8446-114 -> [x] on a wolfSSL capture; to force HRR the
  cached session's namedGroup was patched (CH still wolfSSL-generated) and the
  ticket was issued under a clock shifted +6e9 s so the golden lives until
  2217. 005/041/104 stay partial (no client can send psk_ke-only or omit
  signature_algorithms). Accepting future-issued tickets filed as #347;
  fixing it will need the golden re-captured or a clock seam. Coordinator.
- 2026-11-30, #318: the QPACK replay tests compare the server's encoder and
  decoder streams byte for byte with the ngtcp2 capture; kept exact (the
  captured acks are valid only for that insert sequence, so property checks
  would need a re-capture too). Server-decoder eviction not exercised (the
  client cannot add request headers). Coordinator.
- 2026-11-30, #347: no clock-skew tolerance for future-issued tickets (same
  host shares the clock; a refused ticket only means a full handshake).
  Coordinator.
- 2026-11-30, #317: ngtcp2's client cannot stop a stream or send capsules,
  so (b)/(c) used quic-go v0.62.0 and webtransport-go v0.13.0 from the local
  module cache. The close test only shows a valid capsule is not rejected
  (STOP_SENDING arrives first and closes the session); reassembly rests on
  the split test, which is enough for 9297-024 [x]. Reviewer said the
  request-slot check did not discriminate; the coder disproved it by mutation
  and kept it. Browser capsules not tried; closed the issue (1098c828c).
  Coordinator.
- 2026-11-30, #316: peer is moqtail af2bc0d only (moxygen's public image
  has no usable client; its PREFIX_OVERLAP reading checked in source).
  examples/moqt_chat's NIP-98 room auth rejects moqtail's namespaces, so a
  harness hub (moqt_interop + chat hub settings) was used. The switched
  PUBLISH_DONE code moved 0x3 -> TRACK_ENDED to match moqtail #426 (draft-22
  defines no "switched" code); alias and indirection deleted (no-compat).
  MQ22-188 kept [~] (GOING_AWAY rejection, PUBLISH_DONE on expiry and
  in-flight answers are loopback-only). Issue left open for SSTS (needs the
  browser player), moxygen client and peer-sent WT_DRAIN_SESSION.
  Coordinator.
- 2026-11-30, #340: closed as superseded. The no-container multi-room hub
  (tasks/moqt-chat-rooms.md, 0086cdae7..a2b77e6d8) already gives UI room
  creation, host identity, all end conditions, ended screens and abuse caps.
  Containers would only add isolation and >3 rooms/host at the cost of a
  port per room, per-container cert hashes and a Docker-socket launcher.
  Reopen condition written in the close comment. Coordinator.
- 2026-11-30, #341: implement. A planner writes tasks/https-client-plan.md
  (phased, each phase lands on its own); decisions inside the plan are the
  planner's recommended options, reviewed by Fable before coding.
  Coordinator.
- 2026-11-30, #341 plan review: took all blocking fixes (separate
  ClientHello entry, 0x1301 only, openssl s_server trace pin for the client,
  prefix chain validation, record reassembly, host/path copied, docs moved
  into the nip05d-deletion phase). Also: no listen/accept wrappers, single
  error enum and no NIP-05 cache, simpler DNS (first A/AAAA, no CNAME walk,
  no retransmit), IPv4-loopback-only e2e pin, P-384 CertificateVerify added.
  Kept IPv6 (the issue asks for A/AAAA). Accepted regression: TLS 1.2-only
  hosts fail (Go helper accepted them). Coordinator.
- 2026-11-30, CI: 453f2e6f1 pushed srvrun_recv.c to Halstead bugs 2.11
  (halstead-check is not in the local three-point gate). Fix: move the drain
  helpers into a sibling file. From now on run halstead-check before pushing
  any src/ change. Coordinator.
- 2026-12-01, #341 P1-P7 done (908154297..docs commit; plan closed). Review
  calls taken: DNS ignores not-for-us datagrams (RFC 5452 9.1); IP text
  parsers hoisted to common/bytes/iptext; prefix chain tries limited to
  prefixes whose tail names a stored issuer (CPU bound); EE extension
  allowlist; h1req refuses octets outside 0x21..0x7e; status line without a
  reason accepted, obs-fold still rejected; User-Agent added; tls_seed test
  seam kept out of the public struct; zeroed wired_https_req is idle;
  nip05json skips numbers leniently (nesting > 8 still fails: accepted);
  Alpine CA stage pinned by digest. Accepted regressions vs nip05d: TLS
  1.2-only hosts, no result cache. Guide page split out as #348.
  Coordinator.
- 2026-12-01, #348: the guide snippet runs real GETs against a local
  fixture (Go DNS + HTTPS, CA generated in memory each run, so no key is
  committed and nothing expires) rather than only showing refusals; the
  runner gained a `fixture` field. Fixture port 4434 stays fixed (runner is
  sequential). sleep 3000 / timeout 4000 for sanitizer builds (san-check
  passed locally). Coordinator.
- 2026-12-01, remaining open: #321, #319, #316 stay open (partial; their
  rest needs a peer that can send what is missing). #292 is the Renovate
  dashboard. Loop ends here unless a new issue appears. Coordinator.
