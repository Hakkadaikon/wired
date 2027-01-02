#ifndef APP_WEBRTC_CC_RCNADA_H
#define APP_WEBRTC_CC_RCNADA_H

#include "app/webrtc/cc/rctfrc.h"

/** @file
 * NADA (RFC 8698): a rate from the one-way delay and the loss of each
 * packet, as congestion control feedback (RFC 8888) reports them. All of it
 * runs at the sender. ECN is not used, since nothing is sent with it. */

/** Delay samples the smallest is taken of (RFC 8698 5.1.1). */
#define RCNADA_MIN_OF 15
/** Reports the receive rate is counted over at most. */
#define RCNADA_REPORTS 16

/** Octets that one report acknowledged. */
typedef struct {
  u64 ms;     /**< when it came */
  u32 octets; /**< of RTP */
  u32 took;   /**< ms since the report before, at most LOGWIN */
} rcnada_got;

/** The controller. Times of x_* are ms in Q8. */
typedef struct {
  u32 bps;     /**< r_ref */
  u32 min_bps; /**< RMIN */
  u32 max_bps; /**< RMAX */

  i64 base;              /**< smallest one-way delay, 1/1024 s on two clocks */
  i64 base_new;          /**< the same since base_ms */
  u64 base_ms;           /**< start of the running period */
  i32 dq[RCNADA_MIN_OF]; /**< last queuing delays, ms */
  u8  dq_at;             /**< next entry */
  u8  dq_n;              /**< entries used */

  u32        packets;             /**< of the running report */
  u32        lost;                /**< of them */
  u32        octets;              /**< of those that arrived */
  u32        other;               /**< of packets no feedback is about */
  rcnada_got got[RCNADA_REPORTS]; /**< the last reports */
  u8         got_at;              /**< next entry of got */
  u32        p_loss;              /**< smoothed loss, Q16 */

  u8  started;  /**< there was a report: x_prev and last_ms count */
  i64 x_prev;   /**< last congestion signal */
  u64 last_ms;  /**< last report */
  u64 event_ms; /**< last loss event */
  /** Packets reported since it, then between it and the one before, and so
   * on: loss intervals (RFC 5348 5.3). */
  u32 gap[RCTFRC_IVS + 1];
  u8  gaps;    /**< loss events so far, at most RCTFRC_IVS */
  u64 busy_ms; /**< last report with queuing or loss, plus 1 */
} rcnada;

/** Start at bps. */
void rcnada_init(rcnada* c, u32 bps, u32 min_bps, u32 max_bps);

/** One packet of the report being read arrived.
 * @param c the controller
 * @param now_ms time of the report
 * @param sent    when it was sent, 1/1024 s
 * @param arrived when it arrived, 1/1024 s on the receiver's clock
 * @param octets  its length */
void rcnada_packet(rcnada* c, u64 now_ms, i64 sent, i64 arrived, u32 octets);

/** The same for a packet that was sent twice: its delay is not known. */
void rcnada_again(rcnada* c, u32 octets);

/** A packet was sent that the feedback does not cover. It counts as arrived:
 * the rate is for all that is sent. */
void rcnada_other(rcnada* c, u32 octets);

/** n packets of it did not arrive. */
void rcnada_lost(rcnada* c, u32 n);

/** The report ends: set the rate.
 * @param c the controller
 * @param now_ms time
 * @param rtt_ms  round trip
 * @param limited the rate held packets back; if not it does not rise */
void rcnada_report(rcnada* c, u64 now_ms, u32 rtt_ms, int limited);

/** The queuing delay now, ms. */
u32 rcnada_delay(const rcnada* c);

#endif
