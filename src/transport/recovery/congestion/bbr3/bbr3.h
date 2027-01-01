#ifndef BBR3_BBR3_H
#define BBR3_BBR3_H

#include "common/platform/sys/syscall.h"
#include "transport/recovery/congestion/drate/drate.h"

/** @file
 * BBRv3 congestion control (draft-ietf-ccwg-bbr-07). A pure state machine
 * over the samples of drate.h: no clock and no random source, the caller
 * passes both. Bytes, microseconds, and bytes per second. */

/** "Infinity": compared against, never added to or multiplied. */
#define BBR3_INF (~(u64)0)

/** BBR.ExtraAckedFilterLen (2.12), in rounds. */
#define BBR3_EXTRA_ACKED_ROUNDS 10

/** BBR.state (5.1). BBR3_NO_STATE is only the "None" of undo_state. */
typedef enum {
  BBR3_NO_STATE,
  BBR3_STARTUP,
  BBR3_DRAIN,
  BBR3_PROBE_DOWN,
  BBR3_PROBE_CRUISE,
  BBR3_PROBE_REFILL,
  BBR3_PROBE_UP,
  BBR3_PROBE_RTT
} bbr3_state;

/** What the caller knows at the time of an event. */
typedef struct {
  u64 now_us;   /**< the step's time */
  u64 inflight; /**< C.inflight, in bytes */
} bbr3_now;

/** The state of one path (sections 2.4 to 2.16). Gains, BBR.bdp,
 * C.send_quantum and BBR.max_inflight follow from it and are not stored. */
typedef struct {
  /* Output (2.4) and what the transport gave (2.2). */
  u64 cwnd;
  u64 pacing_bps; /**< C.pacing_rate */
  u64 init_cwnd;  /**< C.InitialCwnd */
  u64 prior_cwnd; /**< last cwnd without loss recovery or PROBE_RTT */
  /* Data rate model (2.9.1, 2.11). */
  u64 bw;           /**< min(max_bw, bw_shortterm) */
  u64 max_bw;       /**< BBR.max_bw; 0 before a sample */
  u64 bw_filter[2]; /**< best rate of this and of the previous cycle */
  u64 bw_shortterm;
  /* Data volume model (2.9.2). */
  u64 min_rtt_us;       /**< BBR3_INF before a sample */
  u64 min_rtt_stamp_us; /**< when min_rtt_us was taken */
  u64 inflight_longterm;
  u64 inflight_shortterm;
  /* Congestion signals of the current loss round (2.10). */
  u64 bw_latest;
  u64 inflight_latest;
  u64 loss_round_delivered; /**< P.delivered that ends the loss round */
  u64 recovery_us;          /**< when the current loss recovery began */
  /* Rounds, full pipe, aggregation (2.7, 2.12, 2.13). */
  u64 next_round_delivered; /**< P.delivered that ends the round */
  u64 full_bw;
  u64 extra_acked;
  u64 extra_acked_start_us; /**< BBR.extra_acked_interval_start */
  u64 extra_acked_delivered;
  /* PROBE_BW (2.14). */
  u64 probe_up_acked_per_inc;
  u64 bw_probe_up_acked;
  u64 cycle_us;         /**< BBR.cycle_stamp */
  u64 bw_probe_wait_us; /**< BBR.bw_probe_wait */
  /* PROBE_RTT (2.16). */
  u64 probe_rtt_done_us; /**< BBR.probe_rtt_done_stamp; 0 = not set */
  u64 probe_rtt_cwnd;
  /* Undo (2.15). */
  u64 undo_cwnd; /**< cwnd to return to; prior_cwnd also serves PROBE_RTT */
  u64 undo_bw_shortterm;
  u64 undo_inflight_shortterm;
  u64 undo_inflight_longterm;

  u32 mss;
  u32 rng; /**< xorshift state, never 0 */
  u32 round_count;
  u32 drain_start_round;
  u32 rounds_since_probe_up;
  u32 loss_events_in_round;
  u32 loss_episode; /**< number of loss recoveries begun */
  /** Best extra_acked sample of each of the last rounds, by round_count. */
  u32 extra_acked_filter[BBR3_EXTRA_ACKED_ROUNDS];

  u8 state;      /**< bbr3_state */
  u8 undo_state; /**< bbr3_state; BBR3_NO_STATE = nothing to undo */
  u8 full_bw_count;
  u8 bw_probe_up_rounds;
  /* Booleans. */
  u8 round_start;
  u8 loss_round_start;
  u8 full_bw_reached;
  u8 full_bw_now;
  u8 idle_restart;
  u8 in_recovery; /**< InLossRecovery() */
  u8 is_loss_in_round;
  u8 episode_ce; /**< the loss episode holds a CE mark: no undo */
  u8 undo_saved; /**< the last loss episode was not undone yet */
  /** The window was full: bit 0 in this round, bit 1 in the last whole
   * one. */
  u8 is_cwnd_limited;
  u8 min_rtt_expired;
  u8 probe_rtt_round_done;
  u8 is_bw_probe_stopping;
  u8 check_probe_loss;
  u8 prev_probe_too_high;
  u8 prev_probe_precautionary;
} bbr3;

/** OnInit (5.2.1) for a path without an RTT sample; the first one sets the
 * pacing rate anew. Start the path's drate together with it. */
void bbr3_init(bbr3* b, u64 now_us, u64 init_cwnd, u64 mss, u32 seed);

/** C.SMSS changed. */
void bbr3_set_mss(bbr3* b, u64 mss);

/** HandleLostPacket (5.5.10.2), once per packet declared lost: after the
 * step's drate_on_acked calls, before drate_finish and bbr3_on_ack. d->lost
 * already includes its bytes, the size given to drate_on_sent. p = 0: a
 * packet without a snapshot; pass 0 also for a zero snapshot or one from
 * before drate_init. */
void bbr3_on_lost(
    bbr3* b, const drate* d, u64 bytes, const drate_snap* p, const bbr3_now* n);

/** The number of the last loss episode; changes when a new one starts. Read
 * it after bbr3_on_lost to learn which one the packet belongs to. */
u32 bbr3_loss_episode(const bbr3* b);

/** HandleSpuriousLossDetection (5.5.11.2): every packet of the episode
 * bbr3_loss_episode() was delivered after all. After the step's
 * drate_on_acked calls, and before bbr3_on_ce and bbr3_on_lost, which can
 * begin another episode. Does nothing for an episode with a CE mark or one
 * undone already. bbr3_on_ack must follow in the same step, even if the late
 * ACK is all the step holds: it caps the restored cwnd. */
void bbr3_on_spurious(bbr3* b, const drate* d);

/** Persistent congestion (RFC 9002 7.6.2): cwnd falls to the minimum window.
 * After the step's bbr3_on_lost calls and its bbr3_on_ack, which would add
 * the acknowledged bytes on top of that window. bbr3_on_spurious can still
 * undo it. */
void bbr3_on_persistent(bbr3* b);

/** The peer's CE count rose (3.7), once per step: after the step's
 * drate_on_acked calls, before bbr3_on_lost. rs is the step's sample; what
 * drate_finish adds is not used. */
void bbr3_on_ce(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n);

/** UpdateOnACK (5.2.3), once per step that acknowledged bytes or undid a
 * loss response: after drate_finish, with the bytes in flight after the
 * step's ACKs and losses. PROBE_RTT marks d as application-limited. */
void bbr3_on_ack(bbr3* b, drate* d, const drate_sample* rs, const bbr3_now* n);

/** OnTransmit (5.2.2, 5.4.1), before drate_on_sent; n->inflight does not
 * hold the packet yet. */
void bbr3_on_send(bbr3* b, const drate* d, const bbr3_now* n);

/** The window is full: data is ready and the next packet does not fit in
 * cwnd. Call it also if the pacer would hold that packet too, or the bounds
 * never grow; not if only the pacer holds it. Counts for this packet-timed
 * round and the next (C.is_cwnd_limited, 2.2). */
void bbr3_note_cwnd_limited(bbr3* b);

/** C.cwnd, in bytes. */
u64 bbr3_cwnd(const bbr3* b);

/** C.pacing_rate, in bytes/s. */
u64 bbr3_pacing_bps(const bbr3* b);

/** BBR.bw, in bytes/s; 0 before a sample. */
u64 bbr3_bw(const bbr3* b);

#endif
