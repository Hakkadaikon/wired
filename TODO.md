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

The bridge (`examples/moqt_chat/server/rtc/`, `POST /rtc`) is in the tree and
described in `examples/moqt_chat/server.md` 5.6. It stays off on Fly.io.

- [ ] Fly.io: measure CPU and memory of the `shared-cpu-1x` / 512 MB machine
      with bridged participants (one peer slot is about 3.5 MB) before the
      bridge is turned on there. The bridge shares the MoQT UDP port; check
      that STUN, DTLS and SRTP pass Fly's UDP path with `WIRED_NO_DF`. Check
      whether Fly's TCP edge hides the clients' addresses: if so, they all
      share the offer rate of one address (2/s).

## Media

- [ ] Congestion control for the RTP we send, or at least the RTP circuit
      breaker (RFC 8083). Chrome's estimator, transport-cc, has no RFC;
      RFC 8888 feedback is coded but not offered.

## Speed and stability

Each item is evaluated first: measure before and after under the same
conditions, keep the change only when it helps and fits the design rules (no
libc, one worker per peer, no transcoding), and record the numbers, also when
the answer is "no". Close an item with either the change or the reason.

Crypto:

- [ ] CR-1. When the same key protects many packets, SRTP reuses the expanded
      AES key and the GHASH table and changes only the IV. (Keys are already
      kept per direction; confirm nothing is recomputed per packet.)
- [ ] CR-2. Where both profiles are offered, DTLS-SRTP picks AES-GCM before
      AES-CTR with HMAC; check it also holds against real browsers' offers.
- [ ] CR-3. Crypto is measured at packet sizes (100 to 1440 bytes), not only
      on large blocks, for SRTP GCM and CM, on x86-64 and aarch64; the
      benchmark can be repeated after every crypto change.
- [ ] CR-4. Where AES-GCM runs on packet-sized input, the AES and GHASH
      instructions are interleaved in one pass.

Packet I/O:

- [ ] IO-1. When one step produces several datagrams for WebRTC peers, they
      leave in one `sendmmsg` call, as QUIC's do.
- [ ] IO-2. While a video frame of equal-sized packets is sent, they leave
      through UDP GSO, if it pays at our packet sizes and rates.
- [ ] IO-3. When a verified packet is forwarded, it passes no queue or copy
      that is not needed; measure the cycles per forwarded packet by stage.
- [ ] IO-4. The UDP socket buffers fit the media load, and the host settings
      for it are documented.
- [ ] IO-5. If the kernel drops datagrams at our socket, the server's log
      shows the count.
- [ ] IO-6. Where several workers share the UDP port, decide whether WebRTC
      can run there too (steering one peer's packets to one worker).

Forwarding and rate control:

- [ ] RC-1. The send rate is the lower of a delay-based and a loss-based
      estimate; audio and video are both counted, headers included.
- [ ] RC-2. If one receiver's path degrades, only that receiver's video
      degrades; the publisher is never slowed to the slowest receiver.
- [ ] RC-3. If the oldest queued packet waits longer than one frame time
      (33 ms), whole frames are skipped until the queue is empty.
- [ ] RC-4. While the media is below the estimate, decide whether padding
      should probe for more; bounded, and never for an idle stream.
- [ ] RC-5. If retransmissions pile up, new and resent packets together stay
      below the rate the receiver acknowledges, and a lost retransmission is
      noticed without waiting for a full round-trip timeout.
- [ ] RC-6. When frames are left out, the sequence numbers and picture IDs
      are rewritten without a gap or a duplicate, and video resumes only at a
      key frame.
- [ ] RC-7. If loss cannot be repaired in time, a key frame is asked for with
      PLI, not FIR; while nobody can use a key frame, none is asked for.
- [ ] RC-8. Evaluate L4S (ECT(1) marking and its feedback).

Browser side (moqt_chat frontend):

- [ ] FE-1. If loss or retransmission grows on a direct connection, the video
      bitrate falls before the resolution or the frame rate.
- [ ] FE-2. If bandwidth or CPU runs short, the screen keeps its resolution
      and the camera its frame rate (`degradationPreference`).
- [ ] FE-3. When an audio packet is lost, in-band FEC (or RED) covers it
      instead of a retransmission.
- [ ] FE-4. The receive buffer target fits the use: conversation low, screen
      without audio lowest.
- [ ] FE-5. If the connection state becomes `failed`, or stays
      `disconnected` for too long, the pair returns to the hub at once.
- [ ] FE-6. While raw video passes through the page, colour conversions and
      copies are as few as the browser allows.
- [ ] FE-7. Bridged and direct connections count NACK, PLI, freezes and
      jitter-buffer delay on both sides, and a long run can be summarised.

Connection set-up:

- [ ] CN-1. Evaluate carrying DTLS inside ICE checks and the SCTP start
      parameters in SDP (fewer round trips to the first media); still drafts,
      so only if a shipping browser speaks them.
- [ ] CN-2. If UDP is blocked, evaluate ICE over TCP (RFC 6544) on the TCP
      port for members that only speak WebRTC.

Capacity:

- [ ] CP-1. Measure how many forwarded streams one core carries with real
      encrypted traffic, and doubt any result that looks too good.

## Verification

- [ ] DTLS 1.2 with Chrome (done with OpenSSL, and with Firefox limited to
      1.2).
- [ ] WebRTC over IPv6, and through the AF_XDP driver.
- [ ] Keep the logs of a browser run next to the ledgers: the runs in
      `docs/verification/interop.md` 7.1 have none in the repository.
