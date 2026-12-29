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
covered by any number here: Safari, Firefox, macOS, phones, real access
networks, a client that uses two real access networks at once, multipath
clients in the field.

Ten more points were checked afterwards, see "Second list".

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

- [x] 1 Event loop without fixed waits — adopted (SDK): the poll wait ends at the earliest deadline of any connection (loss, ACK, next send time) instead of every 25 ms. See "Send times". Commit d9d0599bc.
- [x] 2 Send window against bandwidth x delay — already done for the default, larger size as a build option: 128 KiB per stream is 10 Mbit/s at RTT 100 ms. 64 KiB halves that, 256 KiB doubles it for 9.5 MB more per connection. See "Window sizes". Commit e52fed268.
- [x] 3 No wait for the old stream's close at a Group switch — adopted (SDK): video never waited for the old stream's close; a late FIN now leaves at once instead of after the last ACK. See "Late FIN".
- [x] 4 Voice as DATAGRAM — already done: 20 ms = 1 Object = 1 DATAGRAM (`moqtVoiceClient.ts`), relayed without state (`moqtrun_dg.c`), stream fallback kept (scenario s23).
- [x] 5 Fixed receive buffers and start waits — adopted: the voice buffer and the playhead give back delay they no longer need. See "Voice delay".
- [x] 6 Parallel reads of uni streams — already done, one fault fixed: a stream whose header arrived in two reads was lost in the app (chat, voice, screen, camera). `uniStreamHeader.ts` reads on until the header is whole; tested at every cut.
- [x] 7 Refill of flow-control and stream credit — already done, one fault fixed: stream and connection credit and MAX_STREAMS are raised as data is consumed (`srvrun_grant.c`, `srvrun_reannounce.c`). A stream reset before its first byte, or whose header arrived in pieces, kept its credit; fixed in 9108bfa6c. See "Stream credit".
- [x] 8 Small writes joined — adopted (app): video goes out in writes of up to 8 KB, not 480 bytes; the server already joined its writes, and a late FIN is point 3. See "Video writes". Commit 025440e5b.
- [x] 9 Priorities — adopted (app; the SDK already orders by them): on the uplink chat, voice, camera, screen, attachments through `sendOrder`; on the downlink through Publisher Priority. The browser has no queue for the stream limit to order. DATAGRAM before stream data: see "Send times". See "Priorities".
- [x] 10 Old data is not sent — already done for video: a new Group outranks the old one, delivery timeouts are honoured, and the viewer drops frames of an older Group (point 13). An age limit for queued DATAGRAMs: not adopted, it never acts in a call, see "Age limit".
- [x] 11 First frame in one round trip — already done: SUBSCRIBE carries the request for the current Group, so history and live start in one round trip without waiting for SUBSCRIBE_OK. First picture 89-114 ms after the join in s17.
- [x] 12 Keyframes on demand — a longer keyframe interval: not adopted, see "Keyframe interval". Asking for one when it is needed: adopted, see "Keyframe requests".
- [x] 13 Low-latency encoder and decoder settings — adopted (app): the decoder gives each frame out at once and is configured again only when codec or size change; a frame of an older Group is dropped. The encoder already ran in real-time mode. See "Video writes".
- [x] 14 Jitter buffer follows the measured jitter — adopted: the buffer already grew with the jitter; now it also shrinks again. See "Voice delay".
- [x] 15 Congestion control chosen by measurement — already done, CUBIC stays the default: BBR carries 4.5 to 7 times more at 2 % loss, but holds a queue that DATAGRAMs wait in (p95 73 against 27 ms). An application can choose BBR. See "Send times".
- [x] 16 Bitrate adaptation — hub side adopted: a viewer whose link is too slow is moved to the low variant and back. See "Track switching". Sender side not adopted: the browser gave no connection statistics in any of 4,229 samples, and on a 300 kbps uplink the bitrate already reaches its floor within 13 s.
- [x] 17 Fast connection setup — adopted: the TCP path starts 750 ms after WebTransport and may win after 1250 ms; `TCP_NODELAY` was already set. 0-RTT for rejoin: not adopted, the first flight changes state (PUBLISH, room join) and the server hands out no ticket key. See "Connection setup".
- [x] 18 DATAGRAM loss and capacity — second copy of voice: adopted, see "Voice loss"; DATAGRAMs before streams for voice: adopted, see "Send times"; order by Object ID and capacity already done. age limit for queued DATAGRAMs: not adopted, see "Age limit".
- [x] 19 Copies and allocation — adopted: a piece that only continues a held Object is appended in place instead of joining the whole Object again, see "SDK micro-measurements". No allocation at run time (already so).
- [x] 20 Send as long as possible — adopted with point 1: the loop comes back when the next send is due. An idle server uses 0 ms of CPU per second, as before.
- [x] 21 Batched UDP I/O — GSO and recvmmsg already done; UDP receive buffer raised to 512 KiB: adopted, see "SDK micro-measurements". UDP_GRO: not adopted, clients rarely send runs of equal packets.
- [x] 22 Interactive video without A/V sync — already done: a frame is decoded and drawn as it arrives, there is no A/V sync.
- [x] 23 Generated speech sent as a burst — out of scope: the app has only live microphones.
- [x] 24 Smooth drawing — out of scope: no playout clock; 5-30 fps on a 60 Hz display, drawn at once.
- [x] 25 Multipath QUIC — adopted (SDK, off by default): RFC 10069, see `tasks/rfc10069-plan.md`. No new path policy adopted. A large response may now have 512 packets in flight: adopted, commit 12d763397. The pacer refills by the microsecond: adopted, commit 2f5bf0b2a. Browsers offer no multipath, so chat calls gain nothing from it. See "Multipath".
- [x] 26 QPACK Huffman and table lookup — adopted (SDK): a Huffman code's length is found in one look. No whole-buffer copies per capsule were found. See "SDK micro-measurements".
- [x] 27 Embedded hardware encoders — out of scope: no embedded client.
- [x] 28 Cut-through relay and transport limits — relay already done; limits checked, defaults kept, see "Window sizes". Found on the way and adopted: a stream of a lower priority could wait for ever, see "Stream turns".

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

### Late FIN (points 3 and 8)

In process, round trip 50 ms: a FIN without data leaves after 1 ms instead of
50 ms, and the stream slot is free after 51 ms instead of 100 ms. Calls with
5 % loss, voice with and without delay, a join and a 1 MB attachment show no
regression in the browser. Commit 43177b7fc.

### Stream credit (point 7)

Scenario `s34-voice-uplink-cap` (300 kbps uplink): before, the sender's rate
fell from 43 to about 1 packet per second for good in 4 of 12 runs. With the
fix, none of the 7 runs that finished had a second without voice. With a
555 kbps uplink the longest camera freeze is 1.6-1.8 s in 3 runs; before, it
reached 8 to 45 s in some runs. Commit 9108bfa6c.

### Track switching (point 16)

Scenario `s32-video-latency`, base and new build on the same runner, seeds 1,
2, 3. Frames drawn (screen: both variants).

| Profile | Camera before | Camera after | Screen before | Screen after |
| --- | --- | --- | --- | --- |
| down400 | 600, 567, 656 | 783, 723, 749 | 366, 386, 282 | 436, 466, 459 |
| down600 | 1083, 1053, 1060 | 1108, 1114, 1120 | 519, 551, 510 | 567, 572, 590 |
| loss2-jitter40 | 706, 753, 758 | 901, 792, 884 | 470, 430, 422 | 566, 559, 571 |

Clean links stay on the high variant. The price: much of the screen is shown
640 px wide on slow links. On down600 the longest camera freeze grew (0.44,
0.34, 0.58 to 0.98, 0.62, 2.44 s); the cause was the congestion window, fixed
before this landed, see "Congestion window" below. Commit 5e7a17e21.

### Voice loss (point 18)

Every voice DATAGRAM also carries the frame before it. Concealed frames in %:

| Loss | Before | After |
| --- | --- | --- |
| 1 % | 2.24 | 0.05 |
| 2 % | 4.17 | 0.16 |
| 5 % | 9.71 | 1.00 |
| 5 %, RTT 50 ms, beside video | 10.7, 9.6 | 0.8, 1.1 |

The price: about 24 kbps of uplink per talker, and at 400 kbps downlink fewer
camera frames (771, 770, 717 to 720, 665, 716). Commit 23f32c2fb.

### Connection setup (point 17)

Scenario `s41-join-transport`, 30 joins per setting.

| Link | Join p50 before | after |
| --- | --- | --- |
| UDP blocked | 2169 ms | 1330 ms |
| clean | 96 ms | 94 ms |

With 150 ms each way and 5-10 % loss, 71 of 80 joins still get WebTransport
(77 before). The TCP path in this scenario has the delay but no loss. Commit
b18d2048b.

### Keyframe interval (point 12), not adopted

5 s (camera) and 10 s (screen) instead of 2 s, with requests on demand; seeds
1, 2, 3.

| Value | 2 s | longer |
| --- | --- | --- |
| down400, longest camera freeze, s | 0.99, 0.90, 0.88 | 1.93, 2.36, 2.57 |
| down600, camera p95, ms | 520, 460, 570 | 1205, 1943, 1273 |
| rtt50-loss5, longest screen freeze, s | 0.93, 0.60, 0.58 | 6.69, 6.96, 0.65 |
| down400, uplink, kbps | 763, 761, 779 | 762, 769, 768 |

The encoder spends the saved bits, so the uplink does not get lighter, and a
Group start is where the hub drops and switches.

### Keyframe requests (point 12)

A viewer whose decoder failed or that misses a Group sends a
NEW_GROUP_REQUEST; the 2 s interval stays. Scenario s17 (a viewer joins a
running camera), 8 pairs on shared runners.

| Value | before | after |
| --- | --- | --- |
| longest gap after the join, mean, ms | 442 | 268 |
| longest gap after the join, range, ms | 304-623 | 111-482 |
| first picture, mean, ms | 89 | 99 |

The gap is shorter in 8 of 8 pairs. s13 and s32 (clean, down600, cap-q100,
rtt150-loss5) show no difference beyond the noise.

### Congestion window while the sender has little to send

Found while measuring point 16: the CUBIC clock kept running while the app
sent less than the window allows, and the window then jumped. With the clock
stopped and the target limited to 1.5 times the window (RFC 9438), down600
over 5 seeds: longest camera freeze 1.99, 2.73, 1.23, 1.14, 1.84 s to 0.41,
0.40, 0.38, 0.45, 0.39 s; packets lost 304, 293, 291, 240, 157 to 52, 64, 42,
64, 89. Bulk transfer over 10 Mbps is unchanged (9.5 Mbps). Commits 9330a7970,
e47757d9c, 739a4e181 to b7bfac97b.

### Send times (points 1, 15, 18 and 20)

Loopback with an impairment queue, a quic-go client, medians of 5 runs.

| Case | Before | After |
|---|---|---|
| 1 GET, RTT 20 ms | 5.1 Mbit/s | 68.4 Mbit/s |
| 10 GETs, RTT 20 ms | 6.0 Mbit/s | 100.1 Mbit/s |
| 1 GET, RTT 100 ms | 5 Mbit/s | 13 Mbit/s |
| 1 GET, 50 Mbit/s link, RTT 40 ms | 14.2 Mbit/s | 29.0 Mbit/s |
| DATAGRAM p95 beside bulk data, same link | 125.8 ms | 71.2 ms |

Bulk plus DATAGRAMs on that link, CUBIC against BBR, loss per direction:

| RTT, loss | CUBIC | BBR |
|---|---|---|
| 20 ms, 0 % | 45.6 Mbit/s, p95 66.5 ms | 45.3 Mbit/s, p95 71.5 ms |
| 20 ms, 2 % | 9.6 Mbit/s, p95 27.4 ms | 44.4 Mbit/s, p95 72.9 ms |
| 100 ms, 2 % | 3.0 Mbit/s, p95 123.0 ms | 20.5 Mbit/s, p95 114.0 ms |

One link size and one flow; fairness against other flows was not measured.

Pacing alone made voice worse on a small window: video took the window first
and voice left in bursts (voice loss about
1.1 to 1.4 % at RTT 150 ms and 5 % loss, higher in 13 of 14 pairs).
So a server can send DATAGRAMs before streams, and the chat hub does. A ready
stream that has sent nothing for 800 ms then gets one packet first, so voice
beyond the link's capacity cannot stop everything else.

Calls, 6 seeds per profile, base and head on one runner (run 52095546555):

| Profile | Frames drawn | Longest camera freeze | Longest screen freeze |
|---|---|---|---|
| RTT 150 ms, 5 % loss | 693 to 748 | 1.06 to 0.79 s (5 of 6) | 3.21 to 2.50 s (5 of 6) |
| RTT 50 ms, 5 % loss | 1126 to 1132 | 0.40 to 0.41 s | 0.65 to 0.64 s |
| 600 kbps downlink | 1127 to 1140 | 0.44 to 0.53 s (4 of 6 longer) | 0.89 to 0.97 s (3 of 6) |

Voice loss is equal in all of them. A call sends far below the old limit, so
the gain there is small; bulk transfer gains most.

### Window sizes (points 2 and 28)

One 5 MiB WebTransport stream over loopback with added delay, no loss,
Mbit/s in the second half, median of 3. Memory is reserved, not used: after
that stream the whole process uses 2.7, 2.7 and 3.3 MB.

| Send buffer / packet log | 20 ms | 100 ms | 200 ms | Chat profile, 20 connections |
|---|---|---|---|---|
| 64 KiB / 128 | 23.1 | 5.1 | 2.5 | 224 MB |
| 128 KiB / 128 (default) | 45.6 | 10.2 | 5.1 | 308 MB |
| 256 KiB / 256 | 86.3 | 20.2 | 10.3 | 499 MB |

64 KiB is also 16 bytes too small for the largest piece the relay sends at
once. No fixed limit holds back a whole connection before its streams do. On the
way up, one stream is limited by its 48 KiB receive window: 17.7, 3.8 and
1.9 Mbit/s.

### Stream turns (point 28)

While better streams never stopped, a stream of a lower priority sent
nothing, and of equal streams the lowest slot won. Now equal streams take
turns, and one slice in 16 goes to the stream that waited longest. Four
people, camera and screen, 9 minutes, one attachment (run 52117281230):

| Value | Before | After |
|---|---|---|
| 500 kB attachment at 400 kbps, s | never, 244, never | 100, 110, 110 |
| 1 MB attachment at 600 kbps, s | 161, 177 | 119, 114 |
| Longest screen freeze at 400 kbps, s | 4.2, 4.0, 2.6 | 1.0, 0.9, 0.9 |
| Camera frames drawn at 400 kbps | 6555, 6368, 6465 | 5546, 5615, 5588 |
| Camera p50 at 400 kbps, ms | 817, 845, 816 | 978, 948, 952 |

Voice loss is unchanged. The price is the camera's: it now shares with the
screen and the attachment.

### Video writes (points 8 and 13)

A minute of calls sends 11,800 packets up instead of 17,600 when the link is
not the limit. Base and head on one runner (runs 52118428300, 52118425452):

| Profile | Camera p50, ms | Longest camera freeze, s |
|---|---|---|
| RTT 150 ms, 5 % loss, 3 seeds | 609 to 546 | 0.82 to 0.65 (3 of 3) |
| 600 kbps downlink, 7 seeds | 230 to 232 | 0.55 to 0.53 |
| 350 kbps uplink, 3 seeds, without turns | 463 to 430 | 0.79 to 0.94 (2 of 3 longer) |

Without the stream turns above, camera p50 on the 600 kbps downlink rose by
13 % over 10 seeds. Writes of 16 KB were worse on a 250 kbps uplink in 3 of
3 runs, so the size is 8 KB. The price: on uplinks of 350 kbps or less an
earlier run lost 0.2 to 0.8 points more voice.

### Age limit for queued DATAGRAMs (points 10 and 18), not adopted

Written, tested and measured: voice that waited over 160 ms in the server is
dropped when newer voice waits behind it. In calls of 60 s the limit never
acted, in 12 runs at 400 and 600 kbps downlink and at RTT 150 ms with 5 %
loss, one on a clean link, and 8 more with a link queue of only 50 ms (runs 52134054990 and
52136178650). Voice goes first already (see "Send times").

It does act in the lab, with three people talking without a pause at
400 kbps, RTT 150 ms and 5 % loss: p95 wait 1.3 and 3.1 s without, 0.11 and
0.06 s with the limit. That is two runs a side, and voice frames in time were
not counted. Worth another look if rooms grow beyond four people.

### Stalls found on the way

- A new Group whose first packet was lost filled a store of 8 early frames;
  the server then acknowledged nothing for 4 to 5 s. With 32 the longest
  camera freeze in 12 runs of 120 s is 0.81 s; before, one run reached
  3.59 s. Commit a6231a607, run 52072572452.
- A lost handshake confirmation was not sent again in time, and the setup
  hung: 5 of 120 at 5 % loss and 3 of 56 at 10 %, now 0 and 0. Commit
  8f044778c.
- Video pushed the chat texts out of the shared Object cache. Simulated with
  4 cameras and one screen, a text stayed about 2 s in the 1 MiB cache; with
  a share kept per Track and 2 MiB it stays over 600 s, and a 1 MB attachment
  1.1 s instead of 0.1 s. With 4 cameras and 2 screens a text still goes
  after 3.1 s. Commit 63bb0678f.
- A request stream whose PUBLISH_DONE could not be sent kept its slot. It is
  now reset after 10 s. Commit 63bb0678f.
- Screen sharing with four people on one 4-core runner shows a gap of 1.8 to
  2.5 s at the start. 1.5 to 2.1 s of it pass before the sender opens the
  high-quality stream, 0.01 to 0.04 s on the network; with two people the gap
  is 0.12 s. A limit of the runner, no change made. Run 52156957309.

### SDK micro-measurements (points 19, 21 and 26)

- UDP receive buffer, 8 connections with 5,000 requests each, 15 runs per
  build: 311 dropped datagrams in 10 runs before, 0 after. A longer queue is
  also a longer wait while the server is overloaded. Commit 3da279ce7.
- Huffman decoding of the header strings of one WebTransport CONNECT: 3281 ns
  to 1034 ns. Commit bf9c1d025.
- Relaying a 15 KiB Object that arrives in 13 pieces of 1,200 B, instructions
  per Object, one and eight viewers: reliable track 170,691 to 132,152 and
  225,642 to 187,103; lossy track 116,559 to 78,020 and 136,415 to 97,876. An
  Object in one or two pieces costs 4 to 162 instructions more. Native time
  was too noisy to compare. Commit d9740b828.

### Priorities (point 9)

Base and new build on the same runner, seeds 1 to 4 (cap-q100, 555 kbps
uplink) and 1, 2 (rtt150-loss5).

| Value | Before | After |
| --- | --- | --- |
| cap-q100, camera frames drawn | 192, 205, 206, 206 | 1073, 1081, 1102, 1089 |
| cap-q100, camera p95, ms | 2956, 3027, 2342, 2551 | 362, 357, 338, 354 |
| cap-q100, screen frames drawn | 263, 276, 268, 276 | 238, 261, 256, 251 |
| rtt150-loss5, camera frames drawn | 375, 380 | 757, 689 |
| rtt150-loss5, longest screen freeze, s | 1.15, 1.56 | 4.18, 2.31 |

On a 300 kbps uplink the median chat delay falls from 303 and 267 ms to 167
and 165 ms, and the camera ends at its lowest bitrate in 6 of 6 runs. A 1 MB
attachment beside video on a 600 kbps downlink now arrives after 157-163 s;
before, it never did. The price: the screen waits behind the camera, so it
can stand still longer on a slow, lossy link.

### Screen sharing beside a busy chat

Four people share their screens for 3 minutes; frames drawn per pair of
sharer and viewer, mean of each run.

| Build | A message every 0.5 s | A message every 60 s |
| --- | --- | --- |
| Before | 392, 503, 374, 378, 393, 484, 431, 393 | 667, 704, 675, 661 |
| After | 662, 677, 715, 696, 718 | not measured |

The two builds ran in different jobs. The page rendered the whole chat list
ten times a second in a call; now it renders only what changed. Gaps of 3 s
or more: 5 in the 8 runs before, 0 in the 5 after. Commit 00c76c989.

Not adopted: dropping frames by the number held inside the encoder. Beside
the change above it gave no measurable gain (685, 687, 709, 722, 733 frames,
no gaps), and an encoder that stops answering could hold back the low
variant too.

### Multipath (point 25)

The server can use several paths of one connection when the application turns
it on and the client offers it. It was checked against two independent clients
(`docs/verification/interop.md`, 2.12 and 2.13). Browsers offer no multipath,
so chat calls gain nothing from it.

The numbers below come from GitHub runners with emulated links and a native
client, medians of 10 runs unless noted.

**Path policies, none added.** Five other ways to choose the path against the
default, which takes the path with the lowest RTT that has room. Six networks,
three loads, 62 jobs; 1437 of 1440 runs count (run 52406108293). In the other
three some small files got no answer; fixed since, in 287785445. Change against
the default:

| Policy | 50 MB, two equal paths | 50 MB, a path goes silent | 50 MB, other networks | Live, a path goes silent, latest Object |
|---|---|---|---|---|
| Lowest share of the window in use | -20 % | -31 % | -8 to +7 % | 391 to 579 ms |
| Earliest arrival | -20 % | -34 % | -8 to +1 % | 391 to 573 ms |
| Send again on the other path | 0 % | +1 % | 0 to +1 % | 391 to 101 ms |
| One path per stream | +18 % | +31 % | 0 to +11 % | 391 to 668 ms |
| ACKs only on their own path | 0 % | 0 % | 0 % | 391 to 392 ms |

- The first two make live data wait longer when a path goes silent. Most of
  their gain came from a limit of the default: one stream could have only 128
  packets in flight over all paths. With 256 the gap on two equal paths was 7 %
  (one local run each).
- Sending again helps live data most, but it sends about 6 MB again for a load
  of about 6 MB, and 200 small files on two equal paths take 763 instead of
  464 ms.

**512 packets in flight for a large response, adopted.** Commit 12d763397, run
52436461160, 1920 of 1920 runs complete. A 20 MB file, no loss:

| Link | File, 128 | File, 512 | Live Objects beside it, p95 |
|---|---|---|---|
| 200 Mbit/s, RTT 100 ms | 12.7 s | 4.3 s | 53 to 52 ms |
| 200 Mbit/s, RTT 20 ms | 2.6 s | 1.8 s | 12 to 12 ms |
| 50 Mbit/s, RTT 20 ms | 3.5 s | 3.5 s | 21 to 37 ms |
| two paths of 50 Mbit/s, RTT 20 ms | 2.9 s | 1.8 s | 21 to 32 ms |
| 50 Mbit/s twice, RTT 20 and 100 ms | 3.5 s | 2.5 s | 22 to 37 ms |

- The price: where the file fills the link, live data beside it waits in the
  link's queue; at 50 Mbit/s and RTT 20 ms 185 kB are sent again. Memory: about
  95 KB for 4 connections. `-DWIRED_SENDSESS_WIDE=128` gives the old limit back.
- With 1 % loss the runs scatter too much to show a difference. Small files and
  live data without a file beside them do not change without loss.
- WebTransport streams keep their 128 KiB send buffer, so a call does not
  change.
- Two fixes belong to it, both after this comparison and each tested with
  single local runs. The probe timer also covers packets that are only in the
  send log (same commit): with a late packet lost, 3 of 8 file sizes never
  finished before, all 8 do now. A path that was silent is used again after any
  new acknowledgment from it (2ddfb1bdb): two files of 40 MB with one path
  silent for 3 s take 10.5 instead of 14.3 s.

**Pacer.** With the longer log the pacer became the limit on fast links: 10
packets per 1 ms clock step. Two changes were compared on 16 networks with one
path: 200 and 500 Mbit/s, RTT 5 and 20 ms, a link queue of 16 to 256 packets
(run 52462384972). All 1752 finished runs are complete. 14 jobs at 500 Mbit/s
stopped early at a check of the link queue, so with a queue of 256 packets
these links have only 4 (RTT 5 ms) and 2 runs (RTT 20 ms). A 20 MB file:

| Link, RTT, queue | Today | Burst of 2 ms | Refill per microsecond |
|---|---|---|---|
| 200 Mbit/s, 20 ms, 16 packets | 1812 ms | 3514 ms | 1341 ms |
| 200 Mbit/s, 20 ms, 256 packets | 1812 ms | 995 ms | 994 ms |
| 500 Mbit/s, 5 ms, 16 packets | 1651 ms | 3098 ms | 549 ms |
| 500 Mbit/s, 5 ms, 64 packets | 1654 ms | 517 ms | 414 ms |

- A burst of 2 ms: not adopted. With a queue of 16 packets the file takes 83 to
  94 % longer on all four links.
- Refill per microsecond, same burst of 10 packets, finer wake-up: adopted,
  commit 2f5bf0b2a. The file is 26 to 78 % faster on all 16 networks.
- The price, as measured: server CPU per 20 MB file 86 to 108 ms on average
  (+26 %), beside live data 170 to 198 ms. With short queues more packets are
  dropped (6 to 149 per file in the first row). 200 small files take 34 and
  18 % longer at RTT 5 ms with a queue of 16 packets. At 200 Mbit/s, RTT 5 ms
  and a queue of 256 packets the p95 of live Objects beside the file rises from
  1 to 8 ms.
- The version that landed computes the time of the next wake instead of waking
  every 100 us. Measured again on the 16 networks, 10 runs each, 1300 of 1300
  runs complete (run 52494981940): the file is 21 to 78 % faster, server CPU per
  file 94 to 117 ms (+24 %), beside live data 183 to 211 ms, live data alone 74
  and 75 ms. 200 small files take 12 and 35 % longer at RTT 5 ms with a queue of
  16 packets, with overlapping ranges, and 1 to 27 % less on the other 14. Beside
  63 idle connections the file takes 0.48 instead of 1.69 s.

### All changes together

Scenario `s32-video-latency`, the state before the first change (a95537c61)
against the state with all of them (the measured commit has the code that
landed except for the lower limit of the loss delay). Medians, base and head on
one runner. Runs 52491037150 (6 seeds) and 52493759945 (clean, 20 seeds).

| Profile | Value | Before | After | Seeds that agree |
|---|---|---|---|---|
| down400 | longest screen freeze | 2.79 s | 0.74 s | 6 of 6 |
| down400 | longest camera freeze | 0.90 s | 0.52 s | 6 of 6 |
| down400 | camera p95 | 1.57 s | 1.28 s | 6 of 6 |
| down400 | camera p50 | 0.74 s | 0.97 s | 6 of 6, worse |
| down600 | longest screen freeze | 1.07 s | 0.54 s | 6 of 6 |
| down600 | camera p50 | 0.32 s | 0.21 s | 6 of 6 |
| rtt50-loss5 | voice loss | 10.0 % | 0.9 % | 6 of 6 |
| rtt50-loss5 | longest screen freeze | 0.81 s | 0.58 s | 6 of 6 |
| clean | camera p95 | 5.5 ms | 5.0 ms | no difference |

The multipath work and what followed it (63bb0678f against the same head, 20
seeds, run 52491001994) moves no median by more than 11 %. The longest camera
freeze is about 10 % longer on down400 and down600, in 26 of 40 seeds: too
little to be sure, and not explained.

## Found on the way: idle connections

The pacer runs showed that connections that send nothing slow a file down: every
step walked the response, WebTransport send and reset tables of each of them.
Adopted (4289b6edb): the step reads the flags that already say a table is empty.
A 20 MB file at 500 Mbit/s and 5 ms beside 63 idle hq-interop connections takes
371 instead of 969 ms, with 224 instead of 840 ms of server CPU; beside 16 it
takes 365 instead of 430 ms (medians of 3 local runs). Alone it is unchanged
(365 ms). Idle HTTP/3 connections gain nothing, since their two QPACK streams
keep a send slot in use (20 sessions: 375 and 374 ms), so calls do not get
cheaper. One run alone took 828 ms, not repeated in 12 more and not explained.
Checks: CI, interop 12 of 12, fuzz and 8 call runs (52505055992) pass.

## Second list

Ten less common techniques, checked after the list above. "Measured" means that
a run decided it, "argued" that the code, a missing precondition or a
calculation did. None of them is adopted.

1. Send filler data to find out whether the bitrate can go up: not adopted (argued), the browser gives no delivery rate to read (0 of 4,229 samples). Raising the camera target faster after congestion instead: not adopted (measured), after a limit is lifted to 800 kbps the target is back at 80 % after 10.2 instead of 28.6 s, but the longest freeze grows from 0.49 to 1.36 s (4 of 4, run 52086142763); a gentler step grows it, too (0.49 to 0.58 s, run 52086155072).
2. Video in DATAGRAMs, with only the important parts sent again: not adopted (argued), the video has no layers, so every frame needs the one before it, and QUIC already sends lost stream data again; at RTT 50 ms and 5 % loss 2.4 % of camera frames are not drawn (14 earlier runs).
3. Skip frames while old ones wait, fill spare capacity with filler data: not adopted (argued from earlier runs), the page cannot see the queue, since at a 250 kbps uplink the camera still sends 1158 frames a minute against 1152 on a clean link; filler would add about 1.7 Mbit/s on a fast link, where the camera delay is 2 ms (p50).
4. More redundancy the closer a deadline is: not adopted for video (argued), it needs point 2 first and an RTT far below the deadline. Voice already carries a second copy (measured), 1.00 % concealed frames are left at 5 % loss, see "Voice loss".
5. Choose the path of a video frame by its kind: not adopted (measured, seven networks, 10 runs per case, run 52470769168). Changes are in the p95 time until a frame can be decoded, against the default policy. Keeping dependent frames on the path of the frame they need: -41 and -63 % when one or the other path has regular outages, but +17 % on two equal paths, +18 % when a path is removed, +32 % when one goes silent, and audio p95 +69 % in the first outage case. Delta frames ahead of the other track's keyframe: -2 to +12 %. Keyframes off a path around its known outage: +5 %. One preferred path first: +15 to +203 % on five networks, 0 % on one, -65 % on one. Moving every stream off the path around the known outage, without looking at the frames, gave -63 %, and -67 % in the longest freeze. Open and not measured: remember which path failed recently and avoid it for a while.
6. Bandwidth from the arrival times of a frame's packets: not adopted (argued), it needs the receive time of every packet, which a standard ACK does not carry; no number.
7. Longer bursts from the pacer at the start: not adopted (measured), 24 instead of 12 kB until the first loss makes the first picture and files at most 2.7 % faster and the keyframe p95 at most 4.4 % (270 local runs); later keyframes get slower without a rate limit, median 12 to 23 ms at RTT 50 ms.
8. Start window and rate from the client's last connection: not adopted (the precondition was measured, the gain only calculated), Chrome 146 received the server's token and returned none on any of 11 reconnects; a client that returns it could save up to 3 round trips on a first 100 kB. Worth another look when browsers return the token.
9. Faster slow start: not adopted (argued), by calculation it saves about one round trip per connection, 0.11 of 4.5 s for a 5 MiB stream at RTT 100 ms.
10. SIMD ciphers for a QUIC stack in WebAssembly: out of scope (argued), no QUIC stack of this repo runs in WebAssembly; the browser does the encryption, and the server uses the CPU's AES instructions.
