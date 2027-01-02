#ifndef WEBRTC_RTCDEMUX_H
#define WEBRTC_RTCDEMUX_H

#include "common/bytes/span/span.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"

/**
 * @file
 * Which protocol a datagram on a shared UDP port belongs to, from its first
 * byte (RFC 7983 7 as updated by RFC 9443 3). There is no TURN client here,
 * so 64-79 is QUIC's; ZRTP (16-19) is not spoken, so it is dropped with the
 * unassigned values.
 */

#define RTCDEMUX_DROP 0 /**< matches nothing served here */
#define RTCDEMUX_STUN 1 /**< a STUN message, magic cookie included */
#define RTCDEMUX_DTLS 2 /**< a DTLS record */
#define RTCDEMUX_QUIC 3 /**< a QUIC packet with the QUIC Bit set */
#define RTCDEMUX_RTP 4  /**< SRTP, or SRTCP when rtcdemux_is_rtcp() */

#define RTCDEMUX_STUN_COOKIE 0x2112A442u /**< RFC 8489 5 */

/** 1 for a STUN header (RFC 8489 5: 20 bytes, the cookie at offset 4). */
static inline int rtcdemux_stun_shaped(wired_span dg) {
  return dg.n >= 20 && be_get_be32(dg.p + 4) == RTCDEMUX_STUN_COOKIE;
}

/** What first byte b stands for (RFC 9443 3). */
static inline int rtcdemux_by_byte(u8 b) {
  /* by b / 64: 64-127 and 192-255 have the QUIC Bit set */
  static const u8 by64[4] = {
      RTCDEMUX_DROP, RTCDEMUX_QUIC, RTCDEMUX_RTP, RTCDEMUX_QUIC};
  if ((u8)(b - 20) < 44) { /* 20-63 */
    return RTCDEMUX_DTLS;
  }
  return b < 4 ? RTCDEMUX_STUN : by64[b / 64];
}

/**
 * Class of one datagram. First bytes 0-3 are STUN only with the magic cookie,
 * so a stray datagram does not reach the STUN parser.
 * @param dg the datagram
 * @return a RTCDEMUX_* value; an empty datagram is RTCDEMUX_DROP
 */
static inline int rtcdemux_class(wired_span dg) {
  int c = dg.n ? rtcdemux_by_byte(dg.p[0]) : RTCDEMUX_DROP;
  return c == RTCDEMUX_STUN ? rtcdemux_stun_shaped(dg) * RTCDEMUX_STUN : c;
}

/**
 * Tell SRTCP from SRTP within RTCDEMUX_RTP: RTCP packet types 192-223 in the
 * second byte (RFC 5761 4).
 * @param dg a datagram of class RTCDEMUX_RTP
 * @return 1 RTCP, 0 RTP
 */
static inline int rtcdemux_is_rtcp(wired_span dg) {
  return dg.n >= 2 && (dg.p[1] & 0xe0) == 0xc0;
}

#endif
