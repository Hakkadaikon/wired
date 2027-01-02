#ifndef APP_WEBRTC_RTP_RTCPTM_H
#define APP_WEBRTC_RTP_RTCPTM_H

#include "common/platform/sys/syscall.h"

/** @file
 * When to send RTCP: the interval of RFC 3550 6.3 with timer
 * reconsideration, and the early feedback of RFC 4585 3.5 for a session of
 * two parties (T_dither_max = 0, Tmin = 0). */

/** Octets of IPv4 and UDP header that count as part of every RTCP packet
 * (RFC 3550 6.2). The SRTCP trailer counts too (RFC 3711 3.4): pass the
 * protected length. */
#define RTCPTM_IP_UDP 28

/** What rtcptm_tick asks for. */
enum {
  RTCPTM_NONE,     /**< nothing now */
  RTCPTM_REGULAR,  /**< a full compound packet, with any feedback */
  RTCPTM_FEEDBACK, /**< the waiting feedback, minimal or full compound */
};

/** What rtcptm_early asks for. */
enum {
  RTCPTM_SEND, /**< send the feedback now */
  RTCPTM_WAIT, /**< keep it for the next packet rtcptm_tick asks for */
  RTCPTM_DROP, /**< it would come too late */
};

/** Timer state. Names follow RFC 3550 6.3 and RFC 4585 3.4. */
typedef struct {
  u32 bw;          /**< RTCP bandwidth, octets per second, above 0 */
  u32 rr_ms;       /**< T_rr_interval: least time between regular packets */
  u32 avg16;       /**< avg_rtcp_size, times 16 */
  u32 members;     /**< SSRCs in the session, ours included */
  u32 pmembers;    /**< members when tn was set */
  u32 senders;     /**< those that send RTP */
  u8  we_sent;     /**< we are one of them */
  u8  allow_early; /**< early feedback may be sent */
  u8  sent_rr;     /**< a regular packet was sent: last is valid */
  u64 last;        /**< t_rr_last */
  u64 tp;          /**< last transmission time */
  u64 tn;          /**< next transmission time */
} rtcptm;

/** Join the session.
 *
 * @param t      timer state, overwritten
 * @param now_ms clock
 * @param bw     RTCP octets per second: 5% of the session bandwidth, or the
 *               b=RS and b=RR values (RFC 3550 6.2, RFC 3556)
 * @param rr_ms  T_rr_interval, 0 = none
 * @param size   expected octets of the first packet, protected */
void rtcptm_init(rtcptm* t, u64 now_ms, u32 bw, u32 rr_ms, usz size);

/** Note the session's size after a member came, left (BYE), timed out, or
 * started or stopped sending. Fewer members than before pull the next
 * packet closer (RFC 3550 6.3.4). */
void rtcptm_members(
    rtcptm* t, u64 now_ms, u32 members, u32 senders, int we_sent);

/** Count an RTCP packet sent or received, by its protected length. */
void rtcptm_count(rtcptm* t, usz size);

/** Call when tn has come (or at any time).
 *
 * @param t       timer state
 * @param now_ms  clock
 * @param waiting 1 when feedback is waiting to be sent
 * @return RTCPTM_NONE, RTCPTM_REGULAR or RTCPTM_FEEDBACK */
int rtcptm_tick(rtcptm* t, u64 now_ms, int waiting);

/** Ask to send feedback outside the regular interval (RFC 4585 3.5.2).
 *
 * @param t            timer state
 * @param now_ms       clock
 * @param max_delay_ms T_max_fb_delay: how late the feedback is still useful
 * @return RTCPTM_SEND, RTCPTM_WAIT or RTCPTM_DROP */
int rtcptm_early(rtcptm* t, u64 now_ms, u32 max_delay_ms);

/** Silence after which a member is gone: five intervals of a receiver with
 * the fixed 5 s minimum, whatever interval is used to send (RFC 3550 6.3.5,
 * RFC 8834 4.1). */
u64 rtcptm_timeout(const rtcptm* t);

/** The current interval T_rr. A source silent for two of them is no longer a
 * sender (RFC 3550 6.3.5, 6.3.8). */
u64 rtcptm_interval(const rtcptm* t);

#endif
