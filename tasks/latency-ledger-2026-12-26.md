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
- [ ] 5 Fixed receive buffers and start waits — (adopt, T5).
- [ ] 6 Parallel reads of uni streams — (already done; a header split across chunks loses the stream in the app: T14).
- [ ] 7 Refill of flow-control and stream credit — (already done).
- [ ] 8 Small writes joined — (server: already done; browser video: T6).
- [ ] 9 Priorities — (adopt, T3 and T8). The hub orders by priority; the app never sends one.
- [ ] 10 Old data is not sent — (adopt, T3 and T13). Queued DATAGRAMs have no age limit.
- [ ] 11 First frame in one round trip — (already done). SUBSCRIBE carries the fill request.
- [ ] 12 Keyframes on demand — (adopt, T10). Hub ready, app never asks; fixed 2 s interval.
- [ ] 13 Low-latency encoder and decoder settings — (adopt, T7).
- [ ] 14 Jitter buffer follows the measured jitter — (adopt, T5).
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

Filled in per task.
