#ifndef APP_WEBRTC_RTP_RTCP_CCFB_H
#define APP_WEBRTC_RTP_RTCP_CCFB_H

#include "app/webrtc/rtp/rtcp.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RTP congestion control feedback (RFC 8888 3.1): a log of arrivals per
 * received stream, the report written from it, and the reader. */

/** Arrivals kept per stream, a power of two: 1 s at 256 packets/s, about
 * 2.5 Mbit/s. One report covers at most this many numbers. */
#define RTCP_CC_LOG 256

/** RFC 8888 3.1: most metric blocks for one SSRC. */
#define RTCP_CC_METRICS_MAX 16384

/** Arrival of one packet. */
typedef struct {
  u64 ms;   /**< first copy's arrival */
  u16 seq;  /**< its sequence number */
  u8  ecn;  /**< ECN field: 3 (CE) once any copy had it */
  u8  used; /**< 0 = empty */
  u8  told; /**< a transport-wide report named it (rtcp_tcc.h) */
} rtcp_cc_ent;

/** Arrivals of one SSRC and the range the next report covers. */
typedef struct {
  u32         ssrc;             /**< the stream */
  u8          live;             /**< 0 until the first packet */
  u8          fresh;            /**< a packet arrived since the last report */
  u16         lo;               /**< first number of the next report */
  u16         hi;               /**< highest number received */
  rtcp_cc_ent ent[RTCP_CC_LOG]; /**< number seq in entry seq % LOG */
} rtcp_cc_log;

/** Start an empty log for ssrc. */
void rtcp_cc_init(rtcp_cc_log* l, u32 ssrc);

/** Note an arrival.
 * @param l the log of the stream
 * @param now_ms arrival
 * @param seq number of the packet
 * @param ecn the IP ECN field, 0 when not known */
void rtcp_cc_on_rtp(rtcp_cc_log* l, u64 now_ms, u16 seq, u8 ecn);

/** The arrival of packet seq, 0 = not in the log. */
const rtcp_cc_ent* rtcp_cc_find(const rtcp_cc_log* l, u16 seq);

/** Numbers the next report covers: up to the newest one, at most RTCP_CC_LOG;
 * 0 when nothing came since the last report. */
usz rtcp_cc_count(const rtcp_cc_log* l);

/** The arrival of packet seq if it was not told yet, else 0. */
rtcp_cc_ent* rtcp_cc_untold(rtcp_cc_log* l, u16 seq);

/** Append one report over the live streams among n and start their next
 * ranges. A stream without new packets gets a block without metrics. When not
 * all fit, the report covers the first ones; call again for the rest in
 * another packet (RFC 8888 3.1).
 *
 * @param out gets the packet
 * @param sender SSRC of the report
 * @param now_ms time
 * @param l the logs
 * @param n logs in l
 * @param ntp now, from rtcp_ntp
 * @param at  the stream to begin with; moves past the last one reported, and
 *            past those that are not live
 * @return octets, or 0 when not even one fits or none is left; out is then as
 *         it was */
usz rtcp_put_ccfb(
    wired_obuf*  out,
    u32          sender,
    u64          now_ms,
    u64          ntp,
    rtcp_cc_log* l,
    usz          n,
    usz*         at);

/** One report block read from a packet.
 * views: metrics=caller (into the datagram) */
typedef struct {
  u32        ssrc;    /**< the stream */
  u16        begin;   /**< number of the first metric */
  wired_span metrics; /**< 2 octets per packet */
} rtcp_cc_block;

/** The metric of one packet. */
typedef struct {
  u8  received; /**< 1 = arrived; otherwise the rest is 0 */
  u8  ecn;      /**< ECN field */
  u16 ato;      /**< 1/1024 s before the report's time; 0x1ffe = more than
                     that says, 0x1fff = unknown */
} rtcp_cc_metric;

/** Read block after block of a feedback packet.
 *
 * @param p the packet
 * @param b gets the block
 * @param off start with 0
 * @return 1, or 0 at the end, or when p is no CCFB or a block passes the
 *         end */
int rtcp_cc_next(const rtcp_pkt* p, usz* off, rtcp_cc_block* b);

/** The report time at the end of a feedback packet: the middle 32 bits of
 * an NTP time. @return 1, or 0 when p is no CCFB */
int rtcp_cc_time(const rtcp_pkt* p, u32* rts);

/** Metric i, for packet begin + i. @return 1, or 0 when there is none */
int rtcp_cc_get(const rtcp_cc_block* b, usz i, rtcp_cc_metric* m);

#endif
