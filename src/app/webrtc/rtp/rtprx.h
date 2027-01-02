#ifndef APP_WEBRTC_RTP_RTPRX_H
#define APP_WEBRTC_RTP_RTPRX_H

#include "app/webrtc/rtp/rtcp.h"
#include "common/platform/sys/syscall.h"

/** @file
 * Reception state of one RTP stream: sequence validity, loss and jitter for
 * report blocks (RFC 3550 6.4.1, Appendix A.1, A.3, A.8).
 *
 * A stream counts from its first packet, without A.1's probation of two:
 * that check weeds out packets that are not RTP of this session, and every
 * packet here has passed the SRTP tag check. */

/** Reception state of one SSRC. */
typedef struct {
  u32 ssrc;           /**< the stream */
  u32 clock;          /**< RTP timestamp units per second */
  u8  live;           /**< 0 until the first packet */
  u32 base;           /**< first sequence number */
  u32 max;            /**< extended highest sequence number */
  u32 bad;            /**< number that confirms a restart, or 2^16 + 1 */
  u32 received;       /**< packets counted, late and repeated ones too */
  u32 expected_prior; /**< expected at the last report */
  u32 received_prior; /**< received at the last report */
  u32 transit;        /**< last relative transit time */
  u32 jitter16;       /**< jitter, times 16 */
  u32 lsr;            /**< middle 32 bits of the last SR's NTP time */
  u64 sr_ms;          /**< when that SR arrived */
} rtprx;

/** Start over for ssrc with an RTP clock of clock Hz. */
void rtprx_init(rtprx* rx, u32 ssrc, u32 clock);

/** Count a received packet.
 * @return 1, or 0 when its sequence number is out of range (it is then not
 * counted; two in a row restart the count) */
int rtprx_on_rtp(rtprx* rx, u64 now_ms, u16 seq, u32 ts);

/** Note an SR from this stream's sender. */
void rtprx_on_sr(rtprx* rx, u64 now_ms, const rtcp_sr* sr);

/** Fill the report block and start the next loss interval.
 * @return 1, or 0 when nothing arrived since the last report: the stream is
 * then left out of it (RFC 3550 6.4) */
int rtprx_report(rtprx* rx, u64 now_ms, rtcp_rb* rb);

#endif
