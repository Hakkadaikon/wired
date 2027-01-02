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
- H.264 and VP9, SVC, mobile-native clients: Opus and VP8 match the MoQT
  path and are enough for Chrome and Firefox.

## Bridging WebRTC participants into a moqt_chat room (server side)

The bridge (`examples/moqt_chat/server/rtc/`, `POST /rtc`) is in the tree and
described in `examples/moqt_chat/server.md` 5.6. It stays off on Fly.io.

- [x] CPU and memory under the limits of a `shared-cpu-1x` / 512 MB machine,
      emulated on a local host: 2.7% of a core and 29 MiB for four bridged
      participants (`docs/performance/webrtc-bridge.md`).
- [ ] Before the bridge is turned on at Fly.io: check on the real machine the
      memory with the guest kernel included, and that STUN, DTLS and SRTP pass
      Fly's UDP path with `WIRED_NO_DF`. Turn on the PROXY protocol in the
      same deploy (`server.md` 1.4).

## Media

- [x] Congestion control for the RTP we send: NADA and the circuit breaker
      (RFC 8083), fed by transport-cc, RFC 8888 or receiver reports.

## Speed and stability

Each item is evaluated first: measure before and after under the same
conditions, keep the change only when it helps and fits the design rules (no
libc, one worker per peer, no transcoding), and record the numbers, also when
the answer is "no". Close an item with either the change or the reason.

Crypto:

- [x] CR-1. When the same key protects many packets, SRTP reuses the expanded
      AES key and the GHASH table and changes only the IV. (Keys are already
      kept per direction; confirm nothing is recomputed per packet.)
      Already so: the key and the GHASH table are set up once (230 ns);
      protecting a 100-byte packet takes 68 ns in all.
- [x] CR-2. Where both profiles are offered, DTLS-SRTP picks AES-GCM before
      AES-CTR with HMAC; check it also holds against real browsers' offers.
      Already so: GCM is picked whatever the order; Chrome and Firefox both
      end on it. Safari not seen.
- [x] CR-3. Crypto is measured at packet sizes (100 to 1440 bytes), not only
      on large blocks, for SRTP GCM and CM, on x86-64 and aarch64; the
      benchmark can be repeated after every crypto change.
      Done: `bench/srtp/srtp_bench.c`. aarch64 has not been measured.
- [x] CR-4. Where AES-GCM runs on packet-sized input, the AES and GHASH
      instructions are interleaved in one pass.
      Done: sealing 1200 bytes went from 375 to 213 ns, opening from 357 to
      237 ns.

Packet I/O:

- [x] IO-1. When one step produces several datagrams for WebRTC peers, they
      leave in one `sendmmsg` call, as QUIC's do.
      Not taken: `sendmmsg` saves 3 to 6 % per datagram and is slower for
      one. IO-2 replaces it, and QUIC uses it too.
- [x] IO-2. While a video frame of equal-sized packets is sent, they leave
      through UDP GSO, if it pays at our packet sizes and rates.
      Done: forwarding a 6000-byte frame to two viewers went from 46.4 to
      29.0 µs of CPU time.
- [x] IO-3. When a verified packet is forwarded, it passes no queue or copy
      that is not needed; measure the cycles per forwarded packet by stage.
      Done: measured by stage; `sendmsg` (650 ns) was the largest, and IO-2
      cuts it. The copy for resending stays.
- [x] IO-4. The UDP socket buffers fit the media load, and the host settings
      for it are documented.
      Done: already 512 KiB; `docs/performance/tuning/send.md` 8 has the
      host setting.
- [x] IO-5. If the kernel drops datagrams at our socket, the server's log
      shows the count.
      Done: `udp receive drops` in the log, on the UDP socket only (not
      AF_XDP).
- [x] IO-6. Where several workers share the UDP port, decide whether WebRTC
      can run there too (steering one peer's packets to one worker).
      Not taken: workers are chosen by QUIC connection ID, a WebRTC peer has
      none, and rooms belong to one worker.

Forwarding and rate control:

- [x] RC-1. The send rate is the lower of a delay-based and a loss-based
      estimate; audio and video are both counted, headers included.
      Done: NADA for delay, TFRC loss as the upper bound, overhead counted.
- [x] RC-2. If one receiver's path degrades, only that receiver's video
      degrades; the publisher is never slowed to the slowest receiver.
      Done: the publisher is asked to fit the fastest viewer; slower ones
      get frames left out.
- [x] RC-3. If the oldest queued packet waits longer than one frame time
      (33 ms), whole frames are skipped until the queue is empty.
      Done with 1000 ms instead: 33 ms cut the frames shown at 1 Mbit/s from
      89 to 4 in the simulation.
- [x] RC-4. While the media is below the estimate, decide whether padding
      should probe for more; bounded, and never for an idle stream.
      Not taken: a relay cannot send more than the publisher does, so the
      room found would not be used.
- [x] RC-5. If retransmissions pile up, new and resent packets together stay
      below the rate the receiver acknowledges, and a lost retransmission is
      noticed without waiting for a full round-trip timeout.
      Done: resends come out of the same rate, and the browser's next NACK
      tells of a lost one; nothing waits for a timeout.
- [x] RC-6. When frames are left out, the sequence numbers and picture IDs
      are rewritten without a gap or a duplicate, and video resumes only at a
      key frame.
      Done: tested for sequence numbers and picture IDs.
- [x] RC-7. If loss cannot be repaired in time, a key frame is asked for with
      PLI, not FIR; while nobody can use a key frame, none is asked for.
      Done.
- [x] RC-8. Evaluate L4S (ECT(1) marking and its feedback).
      Not taken: neither Chrome 159 nor Firefox 152 offers ECN feedback by
      default.

Browser side (moqt_chat frontend):

- [x] FE-1. If loss or retransmission grows on a direct connection, the video
      bitrate falls before the resolution or the frame rate.
      Done for the camera at 5 % loss and 150 ms round trip or more, where
      freezes fell from 10.4 to 6.9 s in 25 s. Below that a lower bitrate
      gained nothing.
- [x] FE-2. If bandwidth or CPU runs short, the screen keeps its resolution
      and the camera its frame rate (`degradationPreference`).
      Done: Firefox used to shrink a 1280-wide screen to 320 and now keeps
      it.
- [x] FE-3. When an audio packet is lost, in-band FEC (or RED) covers it
      instead of a retransmission.
      Done: RED between Chromes cut concealed voice at 5 % loss from 1.0 to
      0.1 %, for 33 kbit/s. Firefox keeps Opus FEC.
- [x] FE-4. The receive buffer target fits the use: conversation low, screen
      without audio lowest.
      Not taken: a target of 0 changed nothing, and 150 ms added 35 to 120
      ms of delay.
- [x] FE-5. If the connection state becomes `failed`, or stays
      `disconnected` for too long, the pair returns to the hub at once.
      Already so, on the next 20 ms tick.
- [x] FE-6. While raw video passes through the page, colour conversions and
      copies are as few as the browser allows.
      Not taken: the browsers already pass frames without a copy or a colour
      conversion.
- [x] FE-7. Bridged and direct connections count NACK, PLI, freezes and
      jitter-buffer delay on both sides, and a long run can be summarised.
      Done: `window.__wiredLinkTap` in the page, one log line per peer on
      the server.

Connection set-up:

- [x] CN-1. Evaluate carrying DTLS inside ICE checks and the SCTP start
      parameters in SDP (fewer round trips to the first media); still drafts,
      so only if a shipping browser speaks them.
      Not taken: Chrome 159 and Firefox 152 send neither by default.
- [x] CN-2. If UDP is blocked, evaluate ICE over TCP (RFC 6544) on the TCP
      port for members that only speak WebRTC.
      Not taken: both browsers could, but whoever can send `POST /rtc` has a
      TLS connection and already falls back to QMux over WebSocket, while ICE
      over TCP is not TLS and stops at the same strict networks.

Capacity:

- [x] CP-1. Measure how many forwarded streams one core carries with real
      encrypted traffic, and doubt any result that looks too good.
      The hub takes four bridged participants, and that is the limit it
      reaches first: their 12 video and 12 voice streams (7.1 Mbit/s out)
      passed whole at 1 ms of CPU per 80 ms. So no figure for a full core is
      given: it would be extrapolated, on a loopback path without a network
      card.

## Next: several qualities, a common media format, WHIP and WHEP

Starts after the WebRTC work above has been merged and runs in production. In
this order, each with its own EARS ledger from the then current revision, its
own security audit, and off by default on the server:

End-to-end encryption is not part of these items: it is decided as a layer of
its own. So the hub reads only the headers and the catalog of MS-1, never the
media payload.

- [ ] MS-1. Media format and catalog for MoQT (LOC and MSF, both drafts): a
      publisher lists its tracks, with codec, size, frame rate and bitrate,
      and which of them are the same picture in another quality. moqt_chat
      publishes and reads that catalog in place of its own track names.
- [ ] MS-2. The moqt_chat frontend publishes two qualities of the camera
      when the room has use for the smaller one, and each viewer subscribes
      to the one its path carries (track switching).
- [ ] MS-3. Simulcast for bridged participants (RFC 8853 with RFC 8851 and
      8852): each quality of a browser becomes one track of MS-1, and a slow
      viewer gets the small one instead of a thinned-out large one. Measure
      the publisher's CPU and upstream before and after.
- [ ] MS-4. WHIP (RFC 9725) and WHEP (draft) on the server's HTTP side, so
      that other software can publish into a room and play one. Needs the
      room's authorisation as a bearer token, DELETE and Location, and a limit
      per address; `POST /rtc` is then the same code.

## Verification

- [x] DTLS 1.2 with Chrome (version 146 with a field-trial flag; later ones
      have no switch for it), besides OpenSSL and Firefox.
- [x] WebRTC over IPv6 (in gVisor's network stack), and through the AF_XDP
      driver over IPv4 on a veth pair.
- [x] WebRTC over IPv6 through the AF_XDP driver: the job `webrtc` of
      `.github/workflows/xdp.yml`.
- [ ] Local security e2e for moqt_chat (`just e2e-sec`, apart from
      `e2e-load`): a hostile client for MoQT and for WebRTC beside healthy
      ones of both kinds, one scenario at a time with `--scenario=A-01`. A:
      tokens, NIP-05 and who may subscribe. B: malformed MoQT, SDP, STUN,
      DTLS, SRTP, SCTP and RTCP, and datagrams of no protocol on the shared
      port. C: floods of connections, rooms, direct links, media, tracks and
      STUN. D: id takeover, mixed paths, consent, a host that leaves, a room
      that ended. E: bad events, tags and media. F: addresses shown by
      direct links, direct links off, `--webrtc` guests beside MoQT ones,
      forced fallback, video over the rate of the path. G: NIP-05 answers
      that loop or never end, and secrets in the log. Every scenario checks
      that the server lives, the bad session ends in time, the healthy
      clients notice nothing and a new client can still join. First A-01 to
      A-06, B-01 to B-05, C-01 to C-03, F-01 to F-03.
- [x] The records of the browser runs are in
      `docs/verification/webrtc-runs/`.
