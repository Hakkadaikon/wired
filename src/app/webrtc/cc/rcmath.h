#ifndef APP_WEBRTC_CC_RCMATH_H
#define APP_WEBRTC_CC_RCMATH_H

#include "common/platform/sys/syscall.h"

/** @file
 * Fixed-point arithmetic of the media rate control. Q16 is a number times
 * 65536. */

/** 1 in Q16. */
#define RCMATH_ONE 65536u

/** The square root of v, rounded down. */
u32 rcmath_sqrt(u64 v);

/** e^-x. @param x Q16 @return Q16, 0 from about x = 11 on */
u32 rcmath_exp_neg(u32 x);

/** What one TCP connection gets on a path, in bit/s: the throughput
 * equation of RFC 5348 3.1 with b = 1 and t_RTO = 4 R.
 *
 * @param size   octets of a packet
 * @param rtt_ms round trip; less than 1 counts as 1
 * @param p      loss event rate, Q16; 0 has no limit
 * @return bit/s, at most 2^32 - 1 (also with p = 0) */
u32 rcmath_tcp_bps(u32 size, u32 rtt_ms, u32 p);

/** The same by the short form of RFC 8083 4.3: s / (Tr * sqrt(2 p / 3)). */
u32 rcmath_tcp_simple_bps(u32 size, u32 rtt_ms, u32 p);

#endif
