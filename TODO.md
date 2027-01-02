# WebRTC: a third transport, P2P first

**Goal:** add WebRTC as a transport for the moqt_chat voice/video/data path,
selected in this order per participant pair: (1) WebRTC peer-to-peer via ICE,
(2) the existing MoQT over WebTransport/QUIC path, (3) the existing QMux/TCP
fallback path. CUBIC stays the default congestion control for the QUIC/QMux
paths; this work does not touch BBRv3 (tracked separately).

**Why this order:** WebRTC P2P gives the lowest latency and no relay load on
our server when both peers can reach each other directly. When ICE cannot
find a working candidate pair (symmetric NAT on both sides, UDP fully
blocked, etc.), the existing server-relayed paths already work and become
the fallback — in that order, because WebTransport/QUIC is the faster of the
two existing paths and QMux/TCP is the universal fallback already used today
when UDP itself is blocked.

**Out of scope (decided, do not implement without asking first):**
- **TURN.** No relay server of our own. When ICE has no direct path, the
  client falls through to WebTransport/QUIC or QMux instead of relaying
  WebRTC media through a TURN server. This removes RFC 8656 and most of the
  STUN/TURN credential and permission machinery from scope.
- Browser-to-browser MoQT/QUIC or QMux (those two paths stay server-relayed,
  as today). WebRTC is the only peer-to-peer leg.
- Anything not named in the phases below (no speculative codecs, no
  simulcast/SVC, no mobile-native clients) unless a later phase's extraction
  finds it load-bearing for Chrome/Firefox interop.

## Phases (run in parallel once Phase 0 is done; each is independently usable)

All three media/data phases depend only on Phase 0 (ICE/DTLS/SRTP transport
setup) and the SDK's existing TLS 1.3 / crypto primitives noted there. They
do not depend on each other — voice, video and the data channel can be
built, tested, and landed in any order once Phase 0's connection exists.

### Phase 0: P2P connection setup (ICE + DTLS + SRTP keying) — do this first

This is the shared foundation every other phase needs: without a working
ICE-negotiated, DTLS-secured transport, there is no path to carry RTP, RTCP
or SCTP over.

1. **Extract requirements to EARS**, from primary sources only (IETF
   datatracker / rfc-editor, not summaries), per the repo's
   `hymme:loopeng-extract` skill:
   - RFC 8445 (ICE), RFC 8489 (STUN), RFC 8838 (Trickle ICE), RFC 8839 (SDP
     for ICE), RFC 7675 (STUN consent freshness).
   - RFC 9147 (DTLS 1.3) — check first whether it fully supersedes RFC 6347
     (DTLS 1.2) for our purpose, or whether a real-browser interop test
     forces 1.2 support too; record the finding before implementing.
   - RFC 5764 (DTLS-SRTP keying, the `use_srtp` extension) and RFC 8122 /
     RFC 8842 (SDP fingerprint / setup attributes).
   - RFC 8866 (SDP) and RFC 3264 (offer/answer) — only the subset JSEP
     (RFC 8829, superseded by RFC 9429 — check which is current) actually
     requires for audio/video/data m-lines.
   - RFC 8825 through RFC 8827 (WebRTC overview, security considerations,
     security architecture) for the invariants that constrain every choice
     below (e.g. mandatory encryption, consent freshness).
   - State explicitly in the extraction ledger: no TURN (RFC 8656 excluded
     by this plan), no browser-to-browser MoQT/QMux.
2. State machine and concurrency here (ICE candidate gathering and
   connectivity checks racing against a timeout, DTLS handshake racing ICE
   completion) are exactly the shape `hymme:loop-engineering` (TLA+) is for —
   use it, per the repo's existing rule for state machines with real
   concurrency.
3. **Crypto gaps to fill in `src/crypto/` before this can work** (confirm
   against the spec text, this is a first pass, not exhaustive):
   - DTLS 1.2 and/or 1.3 handshake state machine — the SDK's `src/tls/` is
     TLS-1.3-only today and is NOT a drop-in, because DTLS adds its own
     record layer, retransmission, and (1.2) cookie exchange. Decide reuse
     vs. new state machine during extraction, not during coding.
   - HMAC-SHA1 (`src/crypto/symmetric/hash/` has SHA-1 already; HMAC-SHA1 is
     new) — needed for the STUN message-integrity attribute.
   - AES in counter mode for SRTP (RFC 3711 default cipher; RFC 7714 is the
     AES-GCM alternative and may let us reuse the existing AES-GCM code
     instead — check which one(s) Chrome/Firefox actually offer before
     picking).
   - SRTP/SRTCP packet transform (RFC 3711 framing, replay window, MKI) is
     new regardless of which cipher is chosen.
   - STUN message framing, the fingerprint/integrity attributes, and the
     ICE-specific STUN usage (priority, USE-CANDIDATE, ICE-CONTROLLING/
     CONTROLLED) are new.
   - `src/crypto/pki/cert/selfcert` (self-signed cert generation) and P-256
     look reusable for the DTLS certificate fingerprint; confirm during
     extraction rather than assuming.
4. TDD implementation in `src/app/webrtc/` (new domain; follow
   `.claude/rules/naming-and-unity-build.md` for the module prefix, MECE
   layout, and the three-point build gate in `build-and-verify.md`).
5. **Verification reality check, do this before claiming interop:** this
   SDK's own loopback test proves nothing about compliance
   (`.claude/rules/rfc-and-verification-layers.md`). ICE/DTLS/SRTP must be
   checked against at least one independent real implementation — a real
   browser (Chrome and Firefox, both engines differ on ICE/DTLS details) is
   the natural target here, not just another wired-to-wired test.

### Phase 1: Voice (RTP/RTCP audio over the Phase-0 transport)

Depends only on Phase 0.

1. Extract requirements to EARS from: RFC 3550 (RTP/RTCP), RFC 8834 (media
   transport/RTP usage in WebRTC), RFC 7587 (Opus RTP payload — the chat
   frontend already uses Opus via `micPipeline.ts`/`voiceReceivePipeline.ts`,
   so no new audio codec), RFC 4585 (RTCP feedback profile, AVPF), RFC 8888
   (RTCP congestion-control feedback — note Chrome's actual bandwidth
   estimator, REMB/transport-cc, has no RFC and the relevant drafts are
   expired; record this as a known gap rather than silently skipping).
2. TDD implementation: RTP/RTCP packetization of the existing Opus frames,
   jitter buffer (note `examples/moqt_chat/frontend/src/lib/jitterBuffer.ts`
   already exists for the MoQT path — decide reuse vs. a server-side
   RTP-specific one), loss/feedback handling.
3. Real-peer verification: Chrome and Firefox `getUserMedia`/`RTCPeerConnection`
   audio, not just a wired-to-wired loopback.

### Phase 2: Video (RTP video over the Phase-0 transport)

Depends only on Phase 0 (not on Phase 1 — can be built in parallel with it).

1. Extract requirements to EARS from: RFC 7741 (VP8 RTP payload — the chat
   frontend's `screenSharePipeline.ts` already uses VP8, so likely no new
   video codec for parity with the existing path) and RFC 6184 (H.264, only
   if real-browser interop testing shows VP8-only is insufficient —
   determine this with a spike before committing to H.264's much larger
   RFC). RFC 9628 (VP9) only if needed for the same reason.
2. TDD implementation: RTP video packetization (VP8's payload format has its
   own fragmentation/picture-ID rules, distinct from audio), keyframe
   request handling (PLI/FIR via RTCP feedback, RFC 4585).
3. Real-peer verification against Chrome and Firefox video.

### Phase 3: Data channel (SCTP over DTLS)

Depends only on Phase 0 (not on Phase 1 or 2 — can be built in parallel).

1. Extract requirements to EARS from: RFC 8831 (WebRTC data channels),
   RFC 8832 (data channel establishment protocol, DCEP), RFC 8261 (DTLS
   encapsulation of SCTP), RFC 9260 (SCTP — this alone is 133 pages; scope
   the extraction to the subset DCEP actually needs, e.g. do we need
   multi-homing, do we need RFC 9653's zero-checksum extension — check
   whether Chrome/Firefox send zero-checksum SCTP by default, since getting
   this wrong silently drops data channels).
2. TDD implementation of the SCTP association needed under DTLS, then DCEP
   channel open/close, then the ordered/unordered and reliable/partial-
   reliability delivery modes the API exposes.
3. Real-peer verification against Chrome and Firefox `RTCDataChannel`.

## Bridging WebRTC participants into a moqt_chat room (server side)

Once Phase 0 + at least Phase 1 land, the server must let a WebRTC
participant and a MoQT participant share one room:

- The server terminates each WebRTC participant's audio/video (it is the
  other ICE candidate) and re-publishes it as MoQT objects into the room's
  existing tracks, and the reverse direction too. Since the frontend already
  standardizes on Opus and VP8, this should be a reframing/retiming step
  (RTP timestamp → MoQT object grouping, keyframe alignment), not a
  transcode — confirm this holds once real RTP streams are in hand.
- `examples/moqt_chat/frontend/src/lib/transportSwitch.ts` already chooses
  among transports for the existing paths; the fallback order in this
  document (WebRTC P2P → WebTransport/QUIC → QMux) extends that same
  selection logic with a new first candidate, not a separate code path.
- Fly.io: the existing UDP ports (`examples/moqt_chat/fly.toml`) are for
  MoQT/QUIC. WebRTC ICE needs its own UDP port range (or reuse via ICE's own
  multiplexing — check whether this is practical), and the existing
  `shared-cpu-1x` / 512 MB machine size may not hold once per-participant
  DTLS/SRTP crypto and RTP jitter buffers are added — measure before
  assuming.
- **Security surface:** unauthenticated UDP (STUN binding requests) now
  reaches the server before any TLS/DTLS handshake completes. Amplification-
  attack mitigation (STUN's own anti-amplification guidance, rate limiting)
  and fuzzing of the pre-auth parse path are required, not optional, before
  this ships to the public Fly deployment.

## Ledgers and documentation (keep in step, per `no-compat.md`)

- New `docs/features/<spec>.md` ledgers per the repo's `FORMAT.md`, one
  per RFC actually implemented against (not one giant "WebRTC" ledger).
- `examples/moqt_chat/server.md` and the frontend's relevant docs need the
  new transport and its fallback behavior documented in the same change
  that ships it.
- Update `guide/` pages that describe transport selection.

## Open questions for the next session (do not guess past these)

- DTLS 1.2 vs. 1.3 for the handshake — confirm which browsers actually
  offer before building only one.
- AES-CM vs. AES-GCM for SRTP — confirm from real browser SDP/DTLS
  negotiation, not from the RFCs' existence alone.
- Whether H.264/VP9 are needed at all, or VP8/Opus parity with the existing
  MoQT path is sufficient — decide with a spike against real Chrome/Firefox,
  not in the abstract.
- SCTP scope inside RFC 9260 — likely far less than the full 133-page RFC;
  scope it during extraction, not by reading the whole RFC into every task.
- Fly.io port/capacity plan for WebRTC ICE once Phase 0's real traffic
  shape is known.

This file intentionally stops at scoping and phase breakdown. Detailed
requirement extraction (EARS), the TLA+ modeling Phase 0's state machine
needs, and the task-by-task implementation plan are work for the next
session, via `hymme:loopeng-extract` → `hymme:loop-engineering` →
`superpowers:writing-plans` → `superpowers:subagent-driven-development`,
the same pipeline already used for BBRv3 (`tasks/bbr3-plan.md`) in this repo.
