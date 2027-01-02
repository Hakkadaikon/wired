#ifndef WEBRTC_RTCADDR_H
#define WEBRTC_RTCADDR_H

#include "common/bytes/util/bytes.h"

/**
 * @file
 * The transport address of a WebRTC peer, as the UDP socket reports it.
 */

/** An IPv4 or IPv6 address and a UDP port. */
typedef struct {
  u8  addr[16]; /**< network byte order; IPv4 uses the first 4 bytes */
  u16 port;     /**< host byte order */
  u8  v6;       /**< 1 = IPv6, 0 = IPv4 (never an IPv4-mapped IPv6) */
} rtcaddr;

/** Octets of a->addr that carry the address. */
static inline usz rtcaddr_len(const rtcaddr* a) { return a->v6 ? 16 : 4; }

/**
 * Whether a and b are the same transport address. Of an IPv4
 * address only its 4 bytes count; it never equals an IPv6 address.
 */
static inline int rtcaddr_eq(const rtcaddr* a, const rtcaddr* b) {
  return a->port == b->port && bytes_span_eq(
                                   wired_span_of(a->addr, rtcaddr_len(a)),
                                   wired_span_of(b->addr, rtcaddr_len(b)));
}

#endif
