#ifndef WIRED_UTF8_H
#define WIRED_UTF8_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * UTF-8 (RFC 3629) validation and character-boundary truncation, shared by
 * the WT_CLOSE_SESSION message checks and the RFC 9651 Display String
 * parser. */

/** 1 iff msg is structurally valid UTF-8 (RFC 3629): every byte either
 * starts a correctly-shaped 1/2/3/4-byte sequence (lead byte in range, no
 * overlong/surrogate/out-of-Unicode-range lead patterns) whose continuation
 * bytes are all 0x80-0xBF, or is itself out of range. Used to validate the
 * WT_CLOSE_SESSION Application Error Message
 * (draft-ietf-webtrans-http3-16 SS6).
 * @param msg the candidate UTF-8 bytes
 * @return 1 if valid, 0 otherwise
 */
int utf8_valid(wired_span msg);

/** The largest prefix length of msg, <= cap, that ends on a whole UTF-8
 * character boundary -- for truncating a UTF-8 string to a byte cap
 * without splitting a multi-byte sequence (draft-ietf-webtrans-http3-16
 * SS6: the WT_CLOSE_SESSION sender's own MUST). Walks msg from the start,
 * stopping before any sequence that would cross cap or at the first byte
 * that starts no sequence (an invalid lead byte).
 * @param msg the UTF-8 bytes to truncate
 * @param cap the byte limit (msg.n itself if no truncation is needed)
 * @return the truncated length, <= cap and <= msg.n
 */
usz utf8_truncate_len(wired_span msg, usz cap);

#endif
