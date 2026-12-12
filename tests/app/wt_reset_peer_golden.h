#ifndef TEST_WT_RESET_PEER_GOLDEN_H
#define TEST_WT_RESET_PEER_GOLDEN_H

#include "common/platform/sys/syscall.h"

/* One RESET_STREAM_AT frame (draft-ietf-quic-reliable-stream-reset-11 4)
 * sent by a real WebTransport peer: aiomoqt (gmarzot, on aiopquic /
 * picoquic) withdrawing its announce stream 4 in session 0 against wired.
 * Recorded in commit e04def969 (2026-10-27), whose message quotes the frame
 * as "24 04 c000 52e4a40fa8dc 405e 03". No capture or run log of that
 * session survives in the repository; the nearest surviving aiomoqt run
 * (tasks/loopeng/moqt/interop/run-20261005T143442Z) logs aiomoqt/0.11.1 and
 * holds no RESET_STREAM_AT, so the peer's exact version is not known.
 *
 * 0x24 RESET_STREAM_AT, stream 4, error code 0x52e4a40fa8dc (WebTransport
 * application error 1, draft-ietf-webtrans-http3 4.4), Final Size 94,
 * Reliable Size 3 (the stream header: 0x40 0x41, session id 0). */
static const u8 wt_aiomoqt_reset_at[] = {0x24, 0x04, 0xc0, 0x00, 0x52,
                                         0xe4, 0xa4, 0x0f, 0xa8, 0xdc,
                                         0x40, 0x5e, 0x03};

#endif
