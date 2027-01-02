# WebRTC: what is left

The WebRTC stack (`src/app/webrtc/`, `src/tls/dtls/`), direct connections
between moqt_chat participants and their fallback to the hub over
WebTransport/QUIC and then QMux over WebSocket are in the tree. Design:
`docs/design/webrtc.md`. Limits: `docs/security/limitations/webrtc.md`.
Requirements with no test yet: the `[ ]` items of the WebRTC ledgers
(`docs/features/README.md` 5.11).

CUBIC stays the default congestion control for the QUIC/QMux paths; this
work does not touch BBRv3 (tracked separately).

**Out of scope (decided, do not implement without asking first):**
- **TURN.** No relay server of our own. When ICE has no direct path, the
  client falls through to WebTransport/QUIC or QMux instead of relaying
  WebRTC media through a TURN server. This removes RFC 8656 and most of the
  STUN/TURN credential and permission machinery from scope.
- Browser-to-browser MoQT/QUIC or QMux (those two paths stay server-relayed).
  WebRTC is the only peer-to-peer leg.
- H.264 and VP9, simulcast/SVC, mobile-native clients: Opus and VP8 match
  the MoQT path and are enough for Chrome and Firefox.

## Bridging WebRTC participants into a moqt_chat room (server side)

- [ ] Finish the bridge (`examples/moqt_chat/server/rtc/`, `POST /rtc`) and
      check it with real Chrome and Firefox next to a MoQT participant in one
      room: voice, camera, screen and chat in both directions.
- [ ] Document it in `examples/moqt_chat/server.md` (flags, limits, which
      port has to be reachable).
- [ ] Fly.io: measure CPU and memory of the `shared-cpu-1x` / 512 MB machine
      with bridged participants (one peer slot is about 3.5 MB) before the
      bridge is turned on there. The bridge shares the MoQT UDP port; check
      that STUN, DTLS and SRTP pass Fly's UDP path with `WIRED_NO_DF`.

## Media

- [ ] Congestion control for the RTP we send, or at least the RTP circuit
      breaker (RFC 8083). Chrome's estimator, transport-cc, has no RFC;
      RFC 8888 feedback is coded but not offered.

## Verification

- [ ] DTLS 1.2 with Chrome (done with OpenSSL, and with Firefox limited to
      1.2).
- [ ] WebRTC over IPv6, and through the AF_XDP driver.
- [ ] Keep the logs of a browser run next to the ledgers: the runs in
      `docs/verification/interop.md` 7.1 have none in the repository.
- [ ] Triage V-0347, V-0360 and V-0366 of `docs/security/vuln-ledger.md`
      again: their reason is that the SDK has no TLS 1.2 code.
