#ifndef APP_WEBRTC_RTP_RTCP_H
#define APP_WEBRTC_RTP_RTCP_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RTCP packets (RFC 3550 6, RFC 4585 6, RFC 5104 4.3.1, RFC 8888 3.1): a
 * walk over a compound packet, a reader per packet type, and writers that
 * append one packet to a compound. Every writer returns the octets it
 * appended, or 0 with the buffer untouched when they do not fit. */

/** Packet types. */
#define RTCP_PT_SR 200
#define RTCP_PT_RR 201    /**< receiver report */
#define RTCP_PT_SDES 202  /**< source description: CNAME, MID */
#define RTCP_PT_BYE 203   /**< sources leave the session */
#define RTCP_PT_RTPFB 205 /**< feedback on the transport (RFC 4585 6.2) */
#define RTCP_PT_PSFB 206  /**< feedback on the media (RFC 4585 6.3) */

/** FMT values of RTCP_PT_RTPFB. */
#define RTCP_FMT_NACK 1
#define RTCP_FMT_CCFB 11 /**< congestion control feedback (RFC 8888 3.1) */
/** FMT values of RTCP_PT_PSFB. */
#define RTCP_FMT_PLI 1
#define RTCP_FMT_FIR 4  /**< full intra request: send a key frame */
#define RTCP_FMT_AFB 15 /**< application layer feedback, REMB among it */

/** SDES item types (RFC 3550 6.5.1, RFC 9143 15.1). */
#define RTCP_SDES_CNAME 1
#define RTCP_SDES_MID 15 /**< the a=mid of the media section */

/** Report blocks one SR or RR holds (5-bit RC). */
#define RTCP_RB_MAX 31

/** One packet of a compound.
 * views: body=caller (into the datagram) */
typedef struct {
  u8         pt;    /**< packet type */
  u8         count; /**< RC, SC or FMT */
  wired_span body;  /**< after the 4-octet header, without padding */
} rtcp_pkt;

/** Check a whole datagram (RFC 3550 Appendix A.2): version 2 in every
 * packet, lengths that add up to dg, padding only on the last packet, and
 * SR or RR first.
 *
 * @param dg    the decrypted datagram
 * @param rsize 1 when a=rtcp-rsize was negotiated: any packet may come
 *              first (RFC 5506)
 * @return 1 when rtcp_next may walk it */
int rtcp_check(wired_span dg, int rsize);

/** The packet at *off, which moves to the next one. Unknown types are
 * returned like any other, to be skipped.
 *
 * @return 1, or 0 at the end or at a malformed packet */
int rtcp_next(wired_span dg, usz* off, rtcp_pkt* p);

/** Sender information of an SR (RFC 3550 6.4.1). */
typedef struct {
  u32 ssrc;    /**< the sender */
  u64 ntp;     /**< 32.32 fixed-point seconds since 1900 */
  u32 rtp_ts;  /**< the same instant on the RTP clock */
  u32 packets; /**< RTP packets sent */
  u32 octets;  /**< payload octets sent */
} rtcp_sr;

/** One report block (RFC 3550 6.4.1). */
typedef struct {
  u32 ssrc;     /**< the stream reported on */
  u8  fraction; /**< lost since the last report, of 256 */
  i32 lost;     /**< cumulative, 24-bit signed */
  u32 max_seq;  /**< extended highest sequence number */
  u32 jitter;   /**< RTP timestamp units */
  u32 lsr;      /**< middle 32 bits of the last SR's ntp, 0 = none */
  u32 dlsr;     /**< 1/65536 s since that SR */
} rtcp_rb;

/** Read an SR's sender information.
 * @return 1, or 0 when p is no SR or its blocks pass its end */
int rtcp_get_sr(const rtcp_pkt* p, rtcp_sr* sr);

/** The SSRC that sent an SR or RR. @return 1, 0 when p is neither or is
 * too short for its RC. */
int rtcp_get_sender(const rtcp_pkt* p, u32* ssrc);

/** Report block i of an SR or RR. Octets after the last block (a profile's
 * extension) are ignored.
 * @return 1, or 0 when there is none */
int rtcp_get_rb(const rtcp_pkt* p, usz i, rtcp_rb* rb);

/** The text of an SDES item (RFC 3550 6.5). Reading stops at the first
 * item that passes the end.
 *
 * @param p    an SDES packet; any other has no such item
 * @param ssrc the chunk to look in
 * @param type RTCP_SDES_*
 * @param text receives a view of the text, into the datagram
 * @return 1 when found */
int rtcp_get_sdes(const rtcp_pkt* p, u32 ssrc, u8 type, wired_span* text);

/** Walk the chunks of an SDES that have an item of one type.
 *
 * @param p    an SDES packet; any other has none
 * @param off  start with 0
 * @param type RTCP_SDES_*
 * @param ssrc receives the chunk's source
 * @param text receives a view of the text, into the datagram
 * @return 1, or 0 at the end or where the lengths do not fit */
int rtcp_sdes_next(
    const rtcp_pkt* p, usz* off, u8 type, u32* ssrc, wired_span* text);

/** SSRC i of a BYE (RFC 3550 6.6). @return 1, or 0 when there is none */
int rtcp_get_bye(const rtcp_pkt* p, usz i, u32* ssrc);

/** Append an SR with n report blocks (at most RTCP_RB_MAX). */
usz rtcp_put_sr(wired_obuf* out, const rtcp_sr* sr, const rtcp_rb* rb, usz n);

/** Append an RR with n report blocks (at most RTCP_RB_MAX, may be 0). */
usz rtcp_put_rr(wired_obuf* out, u32 ssrc, const rtcp_rb* rb, usz n);

/** Append an SDES chunk with CNAME and, when mid.n is not 0, MID. */
usz rtcp_put_sdes(wired_obuf* out, u32 ssrc, wired_span cname, wired_span mid);

/** Append a BYE for n SSRCs (at most 31), without a reason. */
usz rtcp_put_bye(wired_obuf* out, const u32* ssrc, usz n);

/** A feedback message (RFC 4585 6.1).
 * views: fci=caller (into the datagram) */
typedef struct {
  u32        sender; /**< SSRC of the packet sender */
  u32        media;  /**< SSRC of the media source (0 in FIR) */
  wired_span fci;    /**< feedback control information */
} rtcp_fb;

/** Read p as feedback of type pt and format fmt.
 * @return 1, or 0 when it is something else or too short */
int rtcp_get_fb(const rtcp_pkt* p, u8 pt, u8 fmt, rtcp_fb* fb);

/** Walk the sequence numbers of a generic NACK (RFC 4585 6.2.1).
 *
 * @param fb  the NACK, from rtcp_get_fb
 * @param pos start with 0
 * @param seq receives the lost number
 * @return 1 and the next lost number, or 0 at the end */
int rtcp_nack_next(const rtcp_fb* fb, u32* pos, u16* seq);

/** One FIR entry (RFC 5104 4.3.1.1). */
typedef struct {
  u32 ssrc; /**< the media sender asked for a key frame */
  u8  seq;  /**< command number: a repeat asks for nothing new */
} rtcp_fir;

/** FIR entry i. @return 1, or 0 when there is none */
int rtcp_get_fir(const rtcp_fb* fb, usz i, rtcp_fir* fir);

/** Append a generic NACK for n sequence numbers in increasing order
 * (modulo 2^16), packed into as few PID, BLP pairs as they allow.
 * @return 0 as well when n is 0: an empty NACK is not valid */
usz rtcp_put_nack(
    wired_obuf* out, u32 sender, u32 media, const u16* seq, usz n);

/** Append a picture loss indication (RFC 4585 6.3.1). */
usz rtcp_put_pli(wired_obuf* out, u32 sender, u32 media);

/** Read a receiver's estimate of the bandwidth (goog-remb,
 * draft-alvestrand-rmcat-remb-03 2.2).
 * @param p the packet
 * @param bps receives bit/s, at most 2^64 - 1
 * @return 1, or 0 when p is something else */
int rtcp_get_remb(const rtcp_pkt* p, u64* bps);

/** Append one for n streams (at most 255). The value is rounded down to 18
 * bits. */
usz rtcp_put_remb(wired_obuf* out, u32 sender, u64 bps, const u32* ssrc, usz n);

/** Append a 4-octet RTCP header and the two SSRCs of a feedback message
 * whose FCI takes fci octets (a multiple of 4), once all of it fits.
 * @return 12 + fci, or 0 */
usz rtcp_put_fb_head(
    wired_obuf* out, u16 pt_fmt, u32 sender, u32 media, usz fci);

/** pt_fmt of rtcp_put_fb_head. */
#define RTCP_FB(pt, fmt) ((u16)((pt) << 8 | (fmt)))

#endif
