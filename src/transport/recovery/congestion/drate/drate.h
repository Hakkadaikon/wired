#ifndef DRATE_DRATE_H
#define DRATE_DRATE_H

#include "common/platform/sys/syscall.h"

/** @file
 * Delivery-rate sampler (draft-ietf-ccwg-bbr-07 4.1). One drate per path;
 * every packet that counts as in flight carries a drate_snap; one
 * drate_sample per server step: drate_begin, the ACKs, the losses,
 * drate_finish. Bytes and microseconds; a rate is bytes per second. */

/** Per-packet state P (4.1.2.1.2): the low 32 bits of each counter and time,
 * read back by wrapping subtraction from the current 64-bit value. */
typedef struct {
  u32 delivered;     /**< C.delivered when it was sent */
  u32 lost;          /**< C.lost when it was sent */
  u32 delivered_us;  /**< C.delivered_time when it was sent */
  u32 first_sent_us; /**< C.first_send_time when it was sent */
  u32 sent_us;       /**< its own send time */
  /** C.inflight with this packet, rounded up to even; bit 0: app-limited. */
  u32 tx_inflight;
} drate_snap;

/** Per-connection state C (4.1.2.1.1). */
typedef struct {
  u64 delivered;     /**< bytes acknowledged so far */
  u64 lost;          /**< bytes declared lost so far */
  u64 delivered_us;  /**< when delivered last grew */
  u64 first_sent_us; /**< send time that starts the next send interval */
  u64 app_limited;   /**< limited until delivered passes this; 0 = not */
  u64 min_rtt_us;    /**< lowest RTT seen; ~0 before a sample */
  u64 start_us;      /**< drate_init's time: older snapshots are not ours */
} drate;

/** Rate sample RS (4.1.2.1.3), one per step. */
typedef struct {
  int has_data;        /**< 1 once a packet with a usable snapshot is in */
  int app_limited;     /**< the newest packet was sent while app-limited */
  u64 rate;            /**< bytes/s; 0 = no reliable sample */
  u64 rtt_us;          /**< RTT of the newest packet; ~0 = none */
  u64 delivered;       /**< bytes delivered over the sampling interval */
  u64 prior_delivered; /**< C.delivered when the newest packet was sent */
  u64 newly_acked;     /**< bytes acknowledged in this step */
  u64 lost;            /**< bytes lost since the newest packet was sent */
  u64 tx_inflight;     /**< C.inflight just after the newest was sent */
  u64 prior_lost;      /**< C.lost when the newest packet was sent */
  u64 send_elapsed_us; /**< send time interval, to last_sent_us (4.1.1.2.3) */
  u64 ack_elapsed_us;  /**< ACK time interval (4.1.1.2.1) */
  u64 last_pn;         /**< packet number of the newest packet */
  u64 last_sent_us;    /**< latest send time acknowledged, snapshot or not */
} drate_sample;

/** Start sampling: counters at 0, both clocks at now_us. Packets sent before
 * this still count as delivered but give no sample. */
void drate_init(drate* d, u64 now_us);

/** OnPacketSent (4.1.2.2): fill out for a packet of bytes sent at now_us,
 * with inflight_before bytes in flight without it. */
void drate_on_sent(
    drate* d, u64 now_us, u64 inflight_before, u32 bytes, drate_snap* out);

/** InitRateSample (4.1.2.3). Every ACK of the step has the same now_us. */
void drate_begin(drate_sample* rs);

/** UpdateRateSample (4.1.2.3) for the newly acknowledged packet pn. p must
 * come from drate_on_sent: an all-zero snapshot is not valid input. */
void drate_on_acked(
    drate*            d,
    drate_sample*     rs,
    u64               pn,
    u32               bytes,
    const drate_snap* p,
    u64               now_us);

/** The same for acknowledged bytes without a snapshot: they count as
 * delivered and advance the send clock, but give no sample themselves. */
void drate_on_acked_bare(
    drate* d, drate_sample* rs, u64 bytes, u64 sent_us, u64 now_us);

/** Count bytes declared lost. */
void drate_on_lost(drate* d, u64 bytes);

/** GenerateRateSample (4.1.2.3), after the step's ACKs and losses. */
void drate_finish(drate* d, drate_sample* rs);

/** MarkConnectionAppLimited (4.1.2.4) with inflight bytes in flight. */
void drate_mark_limited(drate* d, u64 inflight);

#endif
