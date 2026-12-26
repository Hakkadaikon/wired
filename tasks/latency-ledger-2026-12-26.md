# Latency and throughput ledger, 2026-12-26

Goal: check 28 known latency/throughput points of a QUIC / WebTransport / MoQT
stack against this repo, adopt what a measurement supports (in the SDK where it
can live there), and record a verdict with evidence for every one.

Legend: `[ ]` open, `[~]` partly done (the rest is on the line), `[x]` verdict
final with evidence. Verdicts: **adopted**, **already done**, **not adopted**
(measured or argued, reason given), **out of scope**. A verdict in parentheses
is provisional: it comes from reading code only.

Rules: one change at a time; before and after under the same scenario, seed and
machine (4 cores, headless Chrome on loopback, UDP impairment proxy). Not
covered by any number here: Safari, macOS, phones, real access networks.

## Work order

| Task | Points | Where | What |
|---|---|---|---|
| T0 | all | e2e | Capped-downlink profiles with voice, RTT x loss settings, packets per direction in the proxy |
| T1 | 1, 15, 20 | SDK | Wait until the next loss / ACK / pacer deadline, not a fixed 25 ms |
| T2 | 16 | SDK | One shed stream counts as congestion, so a single viewer is downshifted |
| T3 | 9, 10, 18 | SDK | Age limit for queued DATAGRAMs; DATAGRAM before stream data |
| T4 | 3, 8 | SDK | A late FIN leaves at once instead of after the last ACK |
| T5 | 5, 14 | app | Remove the standing voice delay (jitter buffer and playhead) |
| T6 | 8 | app | One write per video frame, not one per 480-byte piece |
| T7 | 13 | app | Drop frames of an older Group; low-latency decoder; no needless configure |
| T8 | 9 | app | Send order and subscriber priority: chat, voice, screen, camera, attachments |
| T9 | 15 | both | Congestion control compared after T1, server and browser side |
| T10 | 12 | app | Keyframes on NEW_GROUP_REQUEST, longer interval |
| T11 | 17 | both | Earlier transport fallback; TLS resumption |
| T12 | 18 | app | Second copy of voice under loss; DTX |
| T13 | 10, 16 | app | Earlier congestion signal; reset of a stale video Group |
| T15 | 25 | SDK | Multipath QUIC (RFC 10069) |
| T14 | 2, 6, 19, 21, 26, 28 | SDK | Buffer sizes, UDP receive buffer, split headers, fragment copies, Huffman |

## Points

- [ ] 1 Event loop without fixed waits — (adopt, T1). The loop has no sleep, but its poll always waits up to 25 ms, whatever timer is due.
- [ ] 2 Send window against bandwidth x delay — (measure, T14). 128 KiB per stream.
- [ ] 3 No wait for the old stream's close at a Group switch — (media: already done; late FIN: T4).
- [ ] 4 Voice as DATAGRAM — (already done). 20 ms = 1 Object = 1 DATAGRAM, stream fallback kept.
- [x] 5 Fixed receive buffers and start waits — adopted: the voice buffer and the playhead give back delay they no longer need. See "Voice delay".
- [ ] 6 Parallel reads of uni streams — (already done; a header split across chunks loses the stream in the app: T14).
- [ ] 7 Refill of flow-control and stream credit — (already done).
- [ ] 8 Small writes joined — (server: already done; browser video: T6).
- [ ] 9 Priorities — (adopt, T3 and T8). The hub orders by priority; the app never sends one.
- [ ] 10 Old data is not sent — (adopt, T3 and T13). Queued DATAGRAMs have no age limit.
- [ ] 11 First frame in one round trip — (already done). SUBSCRIBE carries the fill request.
- [ ] 12 Keyframes on demand — (adopt, T10). Hub ready, app never asks; fixed 2 s interval.
- [ ] 13 Low-latency encoder and decoder settings — (adopt, T7).
- [x] 14 Jitter buffer follows the measured jitter — adopted: the buffer already grew with the jitter; now it also shrinks again. See "Voice delay".
- [ ] 15 Congestion control chosen by measurement — (measure, T9).
- [ ] 16 Bitrate adaptation — (adopt, T2 and T13).
- [ ] 17 Fast connection setup — (adopt, T11). TCP_NODELAY already set.
- [ ] 18 DATAGRAM loss and capacity — (capacity already done; T3, T12).
- [ ] 19 Copies and allocation — (measure, T14). No allocation at run time.
- [ ] 20 Send as long as possible — (already done except the wake-up of T1).
- [ ] 21 Batched UDP I/O — (GSO and recvmmsg already done; receive buffer size: T14).
- [ ] 22 Interactive video without A/V sync — (already done). Frames are drawn as they are decoded.
- [ ] 23 Generated speech sent as a burst — (out of scope). The app has none.
- [ ] 24 Smooth drawing — (out of scope). There is no playout queue to smooth.
- [ ] 25 Multipath QUIC — (adopt, T15). RFC 10069, implemented in the SDK from the RFC text with its own requirement ledger. Browsers do not offer it, so the chat app gains nothing by itself.
- [ ] 26 QPACK Huffman and table lookup — (measure, T14). Decoding goes bit by bit.
- [ ] 27 Embedded hardware encoders — (out of scope).
- [ ] 28 Cut-through relay and transport limits — (relay already done; limits: T14).

## Measurements

### Baseline (server and frontend of 63b738574)

Scenario `s32-video-latency`, 60 s per profile on one 4-core machine, two
runs with impairment seeds 1 and 2 (shown as "seed 1, seed 2"). Latency is
p50/p95 in ms from capture to picture; "drawn" is frames drawn of frames
sent; voice is send to jitter-buffer drain, playback delay not included.

| Profile | Camera ms | Camera drawn | Screen ms | Screen drawn | Voice ms |
|---|---|---|---|---|---|
| clean | 8/84, 5/31 | 100%, 100% | 32/217, 25/90 | 100%, 100% | 53/75, 52/72 |
| delay80 | 176/265, 178/287 | 100%, 99% | 222/594, 221/527 | 99%, 100% | 210/246, 215/247 |
| loss2-jitter40 | 540/1317, 509/1039 | 54%, 62% | 351/1238, 286/1250 | 64%, 75% | 141/195, 139/177 |
| cap-q100 (uplink 555 kbps) | 2106/3946, 1952/3175 | 24%, 29% | 1805/4006, 1772/3130 | 40%, 52% | 146/174, 146/169 |
| down400 | 686/1604, 714/1506 | 44%, 50% | 461/1409, 422/1202 | 62%, 64% | 284/334, 283/344 |
| down600 | 469/820, 385/744 | 92%, 93% | 437/970, 337/934 | 91%, 93% | 279/345, 258/318 |
| rtt50-loss5 | 152/372, 154/363 | 96%, 96% | 191/623, 183/511 | 97%, 97% | 112/147, 111/143 |
| rtt150-loss5 | 1262/1963, 1144/2374 | 40%, 43% | 994/2174, 1219/2618 | 69%, 72% | 215/257, 217/264 |

Two runs of the same build differ by up to about 20% in the camera's p50
and more in p95, so a change counts only when both seeds move the same way
by more than that. The low variant was drawn once in all 16 runs.

Later results are filled in per task.

### Voice delay (points 5 and 14)

Receive delay of voice in ms: jitter-buffer drain p50 plus the playhead lag of
the last quarter, mean over the clients. Both builds of a pair run on the same
CI runner, one after the other; compare within a pair only.

| Scenario | Pairs | Before | After | Concealed frames before / after |
| --- | --- | --- | --- | --- |
| `s1-voice-clean`, 90 s, no impairment | 10 | 73 (58-82) | 59 (54-65) | 0 / 0 |
| `s3-voice-loss`, 2 % loss, 40 ms per leg | 4 | 179 | 180 | 5828 / 5910 |

- Without impairment 9 of 10 pairs are faster and all 20 runs pass the gate.
  With loss the buffer has to stay deep, so nothing changes.
- An earlier version, which waited for two frames past a gap before it called
  the gap a loss, was dropped: with one lost frame every 15 s it had 7 short
  gaps in 3 minutes (18 ms in all) instead of 2 (4 ms).
- Limits: two frames that swap places at the lowest target conceal one of
  them (20 ms); a pause of the page shorter than about 83 ms is never learned
  and costs at most one gap each time; a second page of the same person that
  takes over within the first 5 s of a session can be silent for up to 5.1 s.
