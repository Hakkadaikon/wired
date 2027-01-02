#ifndef APP_WEBRTC_RTP_OPUSPL_H
#define APP_WEBRTC_RTP_OPUSPL_H

#include "common/bytes/span/span.h"

/** @file
 * The RTP payload format for Opus (RFC 7587). A payload is exactly one Opus
 * packet with nothing around it (4.2), so there is nothing to put together
 * or take apart; what the format needs is the packet's duration, by which
 * the timestamp grows. */

/** RTP clock of Opus whatever its sampling rate (RFC 7587 4.1). */
#define OPUSPL_CLOCK 48000
/** RFC 6716 3.2.5: a packet holds at most 120 ms. */
#define OPUSPL_SAMPLES_MAX 5760

/** Samples at 48 kHz in an Opus packet: frame size times frame count, from
 * its TOC octet (RFC 6716 3.1, 3.2).
 * @return 120 to OPUSPL_SAMPLES_MAX, or 0 when the packet is empty, its
 *         frame count is missing or 0, or it is longer than 120 ms */
u32 opuspl_samples(wired_span pkt);

#endif
