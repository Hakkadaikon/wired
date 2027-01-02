#ifndef CRC_CRC32_H
#define CRC_CRC32_H

#include "common/bytes/span/span.h"

/**
 * @file
 * The two reflected 32-bit CRCs of the WebRTC stack. Neither is a MAC: they
 * only tell a protocol's packets from noise.
 */

/**
 * CRC-32 of ITU-T V.42 / RFC 1952 8 (polynomial 0x04C11DB7), as the STUN
 * FINGERPRINT uses it before its XOR (RFC 8489 14.7).
 *
 * @param d bytes to sum
 * @return the CRC
 */
u32 crc32_ieee(wired_span d);

/**
 * CRC32c (Castagnoli) for the SCTP checksum (RFC 9260 Appendix A),
 * streaming: crc32c_sum(crc32c_sum(0, a), b) is the CRC of a || b.
 *
 * SCTP puts the result on the wire least significant byte first.
 *
 * @param state 0 to start, else the value returned for the bytes before d
 * @param d     bytes to add
 * @return the CRC of everything so far
 */
u32 crc32c_sum(u32 state, wired_span d);

#endif
