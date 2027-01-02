#ifndef APP_WEBRTC_RTP_RTPTX_H
#define APP_WEBRTC_RTP_RTPTX_H

#include "app/webrtc/rtp/rtcp.h"
#include "app/webrtc/rtp/rtp.h"
#include "common/platform/sys/syscall.h"

/** @file
 * Sending side of one RTP stream: numbering and timestamps (RFC 3550 5.1),
 * the sender report (6.4.1), round trip and loss from the peer's report
 * blocks, and the protected packets kept for NACKs (RFC 4585 6.2.1). */

/** Send state of one SSRC. It lives as long as the SRTP key: the sequence
 * number goes on when the stream changes owner (RFC 7714 8.4). */
typedef struct {
  u32 ssrc;     /**< the stream */
  u32 clock;    /**< RTP timestamp units per second */
  u16 seq;      /**< next sequence number */
  u32 ts_off;   /**< random offset added to every timestamp */
  u32 packets;  /**< packets sent */
  u32 octets;   /**< payload octets sent */
  u32 last_ts;  /**< timestamp of the last packet */
  u64 last_ms;  /**< when it was sent */
  u8  reports;  /**< reports since the last packet, at most 2 */
  u8  fraction; /**< loss the peer last reported, of 256 */
  i32 lost;     /**< cumulative loss the peer last reported */
  u32 rtt_ms;   /**< last round trip, 0 = not measured */
} rtptx;

/** Start a stream with a random first sequence number and timestamp
 * offset. The sequence number starts below 2^15, so that a receiver whose
 * first packet is late cannot misjudge the SRTP rollover (RFC 3711 3.3.1).
 * @return 1, or 0 when no random octets were available */
int rtptx_init(rtptx* tx, u32 ssrc, u32 clock);

/** Number the next packet: fills seq, ts and ssrc of h, whose payload must
 * be set, and counts it.
 * @param tx       the stream
 * @param now_ms   clock
 * @param media_ts the payload's time in clock units, from any origin
 * @param h        the packet to number */
void rtptx_next(rtptx* tx, u64 now_ms, u32 media_ts, rtp_hdr* h);

/** The sender information for a report going out now. Call once per report.
 *
 * @param tx     the stream
 * @param now_ms the clock rtptx_next is given
 * @param ntp    the same instant, from rtcp_ntp
 * @param sr     receives the sender information
 * @return 1, or 0 when nothing was sent since the last but one report: send
 *         an RR instead (RFC 3550 6.4) */
int rtptx_sr(rtptx* tx, u64 now_ms, u64 ntp, rtcp_sr* sr);

/** Use the peer's report block about this stream: loss, and the round trip
 * when it names an SR of ours (RFC 3550 6.4.1). A time that would be
 * negative is dropped.
 * @return 1 when it told the round trip */
int rtptx_on_rb(rtptx* tx, u64 ntp, const rtcp_rb* rb);

/** NTP time (32.32 seconds since 1900) of a Unix time in ms. */
u64 rtcp_ntp(u64 unix_ms);

/** What a peer that repeats its NACKs can make us send (RFC 4585 8). One
 * packet goes out again at most this often, */
#define RTPTX_RESENDS 10
/** at least this far apart, even while the round trip is unknown or the
 * peer's reports make it look like 0, */
#define RTPTX_RESEND_MIN_MS 20
/** and a stream's resent octets never exceed those sent first. This much of
 * that allowance is kept: a 400 ms burst at 2.5 Mbit/s. */
#define RTPTX_CREDIT_MAX 131072

/** What a slot holds. Only a packet that SRTP protected may leave. */
enum {
  RTPTX_FREE,   /**< nothing */
  RTPTX_WAITS,  /**< a packet that is not protected and was not sent */
  RTPTX_SEALED, /**< a protected packet, as it was sent */
};

/** One packet that waits, or is kept for resending. */
typedef struct {
  u64 sent_ms;           /**< last time it was sent */
  u16 seq;               /**< its sequence number */
  u16 len;               /**< octets in data */
  u16 pay;               /**< payload octets, for rtptx_hist_hold() */
  u8  state;             /**< RTPTX_FREE, RTPTX_WAITS or RTPTX_SEALED */
  u8  resends;           /**< times it was given again */
  u8  data[RTP_PKT_MAX]; /**< the packet */
} rtptx_slot;

/** The last packets of a stream: what waits, and the others as they went
 * out. The slots are the
 * caller's and must outlive it. */
typedef struct {
  rtptx_slot* slots;  /**< n slots, packet seq in slot seq % n */
  usz         n;      /**< a power of two, at most 32768 */
  usz         credit; /**< octets that may be resent */
} rtptx_hist;

/** Use n slots (a power of two), which must outlive h. */
void rtptx_hist_init(rtptx_hist* h, rtptx_slot* slots, usz n);

/** Keep a packet that is sent later and is not protected yet.
 * @param h the memory
 * @param seq number of the packet
 * @param pkt the packet
 * @param pay octets of its payload
 * @return 1, or 0 when pkt is too long */
int rtptx_hist_hold(rtptx_hist* h, u16 seq, wired_span pkt, usz pay);

/** Take packet seq out to protect it in its slot. The slot counts as free
 * until rtptx_hist_sealed(): a packet SRTP refuses is not kept.
 * @return the slot, or 0 when the packet does not wait */
rtptx_slot* rtptx_hist_take(rtptx_hist* h, u16 seq);

/** The packet taken into s is protected and was sent. It is sent again octet
 * for octet: protecting a second packet under the same number would repeat its
 * IV (RFC 3711 9.1).
 * @param h the memory
 * @param s from rtptx_hist_take()
 * @param now_ms clock
 * @param len octets of the protected packet */
void rtptx_hist_sealed(rtptx_hist* h, rtptx_slot* s, u64 now_ms, usz len);

/** The packet a NACK asks for. Call once per number asked for; the packet
 * counts as sent.
 *
 * @param h      the kept packets
 * @param now_ms clock
 * @param rtt_ms a packet sent less than this long ago is not given again:
 *               the NACK cannot have seen it
 * @param seq    the sequence number asked for
 * @return a view into the slot, empty when unknown, overwritten, sent too
 *         recently or too often, or the stream's allowance is used up */
wired_span rtptx_hist_get(rtptx_hist* h, u64 now_ms, u32 rtt_ms, u16 seq);

#endif
