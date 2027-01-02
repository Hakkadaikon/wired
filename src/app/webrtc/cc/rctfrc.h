#ifndef APP_WEBRTC_CC_RCTFRC_H
#define APP_WEBRTC_CC_RCTFRC_H

#include "app/webrtc/cc/rcmath.h"

/** @file
 * A rate from RTCP receiver reports alone, for browsers that send no
 * congestion control feedback: what one TCP connection would get at the
 * reported loss and round trip (RFC 5348, RFC 4585 7). */

/** Intervals the loss is averaged over (RFC 5348 5.4). */
#define RCTFRC_IVS 8

/** Their weights, newest first, times 5. */
extern const u8 rctfrc_weight[RCTFRC_IVS];

/** Intervals rctfrc_losing() looks at. */
#define RCTFRC_LOSING 3

/** What the reports said about one interval. */
typedef struct {
  u32 expected; /**< packets the receiver should have got */
  u32 lost;     /**< of them lost, resent or not; at most expected */
  u32 size;     /**< mean octets of a packet; rctfrc_step() fills it in */
} rctfrc_iv;

/** One closed interval, for rctfrc_step(). */
typedef struct {
  rctfrc_iv iv;      /**< the counts */
  u32       ms;      /**< its length, above 0 */
  u32       rtt_ms;  /**< round trip */
  u32       size;    /**< mean octets of a packet */
  u32       bps;     /**< rate sent during it */
  u8        limited; /**< the rate held packets back: more could be used */
} rctfrc_in;

/** The controller. */
typedef struct {
  u32       bps;            /**< allowed rate */
  u32       min_bps;        /**< never below */
  u32       max_bps;        /**< never above */
  u32       top_bps;        /**< what arrived at the last loss, 0 = none yet */
  u8        at;             /**< next entry of iv */
  rctfrc_iv iv[RCTFRC_IVS]; /**< the last intervals; lost counts events */
} rctfrc;

/** Start at bps. */
void rctfrc_init(rctfrc* c, u32 bps, u32 min_bps, u32 max_bps);

/** Loss event rate over the kept intervals, Q16. */
u32 rctfrc_loss(const rctfrc* c);

/** One of the last RCTFRC_LOSING intervals had loss. */
int rctfrc_losing(const rctfrc* c);

/** Use one interval. The rate falls to what the equation gives. It rises
 * towards that, never to more than twice what arrived: by as much again
 * until the first loss, later by a quarter, and by a twentieth around the
 * rate that led to the last loss, because a report comes only once in many
 * round trips and every step too far costs packets until then. */
void rctfrc_step(rctfrc* c, const rctfrc_in* in);

#endif
