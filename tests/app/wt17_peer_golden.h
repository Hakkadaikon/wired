#ifndef TEST_WT17_PEER_GOLDEN_H
#define TEST_WT17_PEER_GOLDEN_H

#include "common/platform/sys/syscall.h"

/* The control stream (RFC 9114 6.2.1, client uni stream 2, offset 0, the
 * whole 49-byte STREAM frame) of a real draft-17 WebTransport client:
 * ngtcp2-interop-webtransport image
 * sha256:af6f1d7402275b9a9da44e011c54146d6ba8400ca238c624d29e242897d6cdf8
 * (bsslwtclient), quic-interop-runner handshake case against wired,
 * 2026-12-10 (logs_2026-12-10T03:52:10). Decrypted from the sim pcap with
 * the client's key log; the client's own log names the frame
 * "STREAM(0xa) id=0x2 fin=0 offset=0 len=49".
 *
 * 0x00 control stream type, then SETTINGS (0x04, length 46):
 *   0x06 MAX_FIELD_SECTION_SIZE = 2^62-1   0x01 QPACK_MAX_TABLE_CAPACITY = 4096
 *   0x07 QPACK_BLOCKED_STREAMS = 100       0x33 H3_DATAGRAM = 1
 *   0x20b8933b WT_ENABLED (-17) = 1        0x2c7cf000 WT_ENABLED (-15/-16) = 1
 *   0x14e9cd29 reserved (GREASE) = 1       0xc671706a WT_MAX_SESSIONS (-07) = 1
 *   0x2b603742 ENABLE_WEBTRANSPORT (-02) = 1 */
static const u8 wt17_ngtcp2_ctrl[] = {
    0x00, 0x04, 0x2e, 0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x01, 0x50, 0x00, 0x07, 0x40, 0x64, 0x33, 0x01,
    0xa0, 0xb8, 0x93, 0x3b, 0x01, 0xac, 0x7c, 0xf0, 0x00, 0x01,
    0x94, 0xe9, 0xcd, 0x29, 0x01, 0xc0, 0x00, 0x00, 0x00, 0xc6,
    0x71, 0x70, 0x6a, 0x01, 0xab, 0x60, 0x37, 0x42, 0x01};

#endif
