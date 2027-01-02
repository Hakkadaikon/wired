#ifndef APP_WEBRTC_RTP_RTPNACK_H
#define APP_WEBRTC_RTP_RTPNACK_H

#include "common/platform/sys/syscall.h"

/** @file
 * Which packets of one received stream are missing and when to ask for
 * them again with a generic NACK (RFC 4585 6.2.1). */

/** Missing packets tracked at once. A burst longer than this is not worth
 * repairing packet by packet: a VP8 key frame of 128 packets is 140 KB. */
#define RTPNACK_MAX 128
/** Requests per packet before it is given up. */
#define RTPNACK_TRIES 10
/** Wait before the first request: packets swapped on the path arrive. */
#define RTPNACK_REORDER_MS 10
/** Shortest wait between two requests for the same packet. */
#define RTPNACK_RETRY_MIN_MS 20

/** One missing packet. */
typedef struct {
  u64 next_ms; /**< when to ask (again) */
  u16 seq;     /**< its sequence number */
  u8  tries;   /**< requests sent */
} rtpnack_ent;

/** The missing packets of one stream, in sequence order. */
typedef struct {
  rtpnack_ent ent[RTPNACK_MAX]; /**< ent[0..n) */
  usz         n;                /**< missing packets */
  u16         hi;               /**< highest sequence number received */
  u8          live;             /**< 0 until the first packet */
} rtpnack;

/** Forget everything. */
void rtpnack_init(rtpnack* k);

/** Note a received packet: it is no longer missing, and the numbers it
 * skipped are.
 * @return 1, or 0 when more are missing than can be tracked: the list is
 * emptied and only a key frame helps */
int rtpnack_on_rtp(rtpnack* k, u64 now_ms, u16 seq);

/** Take the sequence numbers to ask for now, oldest first. Packets asked
 * for RTPNACK_TRIES times are dropped.
 *
 * @param k      the missing packets
 * @param now_ms clock
 * @param rtt_ms round trip, 0 when unknown: a packet is not asked for again
 *               before the last request can have been answered
 * @param seq    receives at most cap numbers, for rtcp_put_nack
 * @param cap    room at seq; what does not fit stays due
 * @return how many */
usz rtpnack_due(rtpnack* k, u64 now_ms, u32 rtt_ms, u16* seq, usz cap);

#endif
