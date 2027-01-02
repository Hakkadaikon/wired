#ifndef APP_WEBRTC_RTP_RTP_H
#define APP_WEBRTC_RTP_RTP_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RFC 3550 5.1, 5.3.1: reading and writing one RTP packet, and looking up
 * an RFC 8285 header extension element. */

/** RFC 3550 5.1: octets of the fixed header. */
#define RTP_FIXED_HDR 12
/** Largest RTP packet kept by the reorder and resend buffers. Browsers cap
 * an IP packet at 1200-1250 bytes (libwebrtc's default path MTU is 1200,
 * plus SRTP overhead); a full Ethernet payload leaves room for both. */
#define RTP_PKT_MAX 1500

/** Signed distance from sequence number b to a, modulo 2^16 (RFC 1982):
 * above 0 when a is newer. */
static inline i32 rtp_seq_diff(u16 a, u16 b) {
  i32 d = (u16)(a - b);
  return d - ((d & 0x8000) << 1);
}

/** One RTP header with its variable parts.
 * views: ext=caller, payload=caller (both into the parsed packet, or the
 * bytes to write). */
typedef struct {
  u8         pt;          /**< payload type, 7 bits */
  u8         marker;      /**< M bit */
  u16        seq;         /**< sequence number */
  u32        ts;          /**< timestamp */
  u32        ssrc;        /**< synchronization source */
  u16        ext_profile; /**< "defined by profile" bits; 0 = no extension */
  wired_span ext;         /**< extension body without its 4-octet head */
  wired_span payload;     /**< payload without padding */
} rtp_hdr;

/** Octets before the payload: fixed header, CSRC list and extension
 * (RFC 3550 5.1, 5.3.1). Padding is not looked at, so this also works on an
 * SRTP packet.
 *
 * @return the length, or 0 when the version is not 2 or a part passes the
 * end of pkt */
usz rtp_hdr_len(wired_span pkt);

/** 1 when a datagram on a port shared by RTP and RTCP is RTCP: the second
 * octet is in 192-223 (RFC 5761 4). Looks at the cleartext header only. */
int rtp_is_rtcp(wired_span pkt);

/** Read pkt into h (RFC 3550 5.1, Appendix A.1). CSRCs are skipped and
 * padding is removed.
 *
 * @return 1, or 0 when malformed (h is then unspecified) */
int rtp_parse(wired_span pkt, rtp_hdr* h);

/** Append the packet h describes to out: no CSRC, no padding. An extension
 * is written when ext_profile is not 0, zero-filled to a 32-bit boundary.
 *
 * @return octets appended, or 0 (out untouched) when it does not fit */
usz rtp_write(const rtp_hdr* h, wired_obuf* out);

/** Find the RFC 8285 extension element with local identifier id (1-14 in
 * the one-byte form, 1-255 in the two-byte form).
 *
 * @param h   a packet read by rtp_parse
 * @param id  from the a=extmap line of the SDP
 * @param val receives a view of the element's data
 * @return 1 when found */
int rtp_ext_find(const rtp_hdr* h, u8 id, wired_span* val);

#endif
