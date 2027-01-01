#ifndef BBR3_BBR3_IMPL_H
#define BBR3_BBR3_IMPL_H

#include "common/bytes/util/num.h"
#include "transport/recovery/congestion/bbr3/bbr3.h"
#include "transport/recovery/congestion/drate/drate.h"

/** @file
 * Shared by the bbr3_*.c files; draft-ietf-ccwg-bbr-07. Gains in percent. */

#define BBR3_MIN_RTT_WIN_US 10000000u /* MinRTTFilterLen (2.16.1) */
#define BBR3_PROBE_RTT_GAIN 50u       /* ProbeRTTCwndGain (2.16.2) */

/* BBR.MinPipeCwnd (2.8). */
static inline u64 bbr3_min_pipe(const bbr3* b) { return 4 * (u64)b->mss; }

/* 1 if the step acknowledged a packet sent once C.delivered had reached
 * delivered: the test that ends a round (5.5.1) and a loss round
 * (5.5.10.3). A step without a reliable rate, which includes one without
 * has_data, ends neither: the next step with one does. */
static inline int bbr3_sent_since(const drate_sample* rs, u64 delivered) {
  return rs->rate != 0 && rs->prior_delivered >= delivered;
}

/* IsInAProbeBWState (5.3.3.9). */
static inline int bbr3_in_probe_bw(const bbr3* b) {
  return b->state >= BBR3_PROBE_DOWN && b->state <= BBR3_PROBE_UP;
}

/* ---- bbr3_model.c ---- */

/** StartRound (5.5.1): the round ends with a packet sent from now on. */
void bbr3_start_round(bbr3* b, const drate* d);

/** UpdateMaxBw with UpdateRound (5.5.5, 5.5.1). */
void bbr3_update_max_bw(bbr3* b, const drate* d, const drate_sample* rs);

/** AdvanceMaxBwFilter (5.5.6): a new PROBE_BW cycle. */
void bbr3_advance_max_bw(bbr3* b);

/** UpdateMinRTT (5.3.4.3, 5.5.7). */
void bbr3_update_min_rtt(bbr3* b, const drate_sample* rs, u64 now_us);

/** UpdateACKAggregation (5.5.9), after bbr3_update_max_bw. */
void bbr3_update_extra_acked(bbr3* b, const drate_sample* rs, u64 now_us);

/** BoundBWForModel (5.5.10.3). */
void bbr3_bound_bw(bbr3* b);

/* ---- bbr3_ctl.c ---- */

/** Bytes delivered at bw in us; stops short of overflow. */
u64 bbr3_volume(u64 bw, u64 us);

/** InitPacingRate (5.6.2) from an RTT of rtt_us, not 0. */
void bbr3_init_pacing(bbr3* b, u64 rtt_us);

/** SetPacingRateWithGain (5.6.2). */
void bbr3_set_pacing(bbr3* b, u32 gain);

/** BDPMultiple (5.6.4.2) for the bandwidth bw: b->bw or b->max_bw. */
u64 bbr3_bdp_multiple(const bbr3* b, u64 bw, u32 gain);

/** C.send_quantum (5.6.3): 1 ms of the pacing rate, from 2 packets to
 * 64 KBytes. */
u64 bbr3_send_quantum(const bbr3* b);

/** Inflight (5.6.4.2) for the bandwidth bw. */
u64 bbr3_inflight(const bbr3* b, u64 bw, u32 gain);

/** InflightWithHeadroom (5.3.3.9). */
u64 bbr3_headroom(const bbr3* b);

/** ProbeRTTCwnd (5.6.4.5). */
u64 bbr3_probe_rtt_cwnd(const bbr3* b);

/** SaveCwnd and RestoreCwnd (5.6.4.4). Save before in_recovery or state
 * changes: it reads both. */
void bbr3_save_cwnd(bbr3* b);
void bbr3_restore_cwnd(bbr3* b);

/** UpdateControlParameters (5.2.3): pacing rate, then cwnd. */
void bbr3_update_control(bbr3* b, const drate* d, const drate_sample* rs);

/* ---- bbr3_loss.c ---- */

/** NoteLoss (5.5.10.2). The first loss outside a recovery begins one and
 * saves cwnd and the undo state (5.5.11.1). */
void bbr3_note_loss(bbr3* b, const drate* d, u64 now_us);

/** IsInflightTooHigh (5.5.10.2): more than 2% of tx_inflight was lost. */
int bbr3_too_high(const drate_sample* rs);

/** TargetInflight (5.3.3.8). */
u64 bbr3_target_inflight(const bbr3* b);

/** HandleInflightTooHigh (5.5.10.2) except its transition: 1 if the state is
 * PROBE_UP, and the caller has to start PROBE_DOWN at once. */
int bbr3_handle_too_high(bbr3* b, const drate_sample* rs);

/** UpdateLatestDeliverySignals (5.5.10.3). */
void bbr3_update_latest(bbr3* b, const drate* d, const drate_sample* rs);

/** AdvanceLatestDeliverySignals (5.5.10.3). */
void bbr3_advance_latest(bbr3* b, const drate_sample* rs);

/** ResetCongestionSignals (5.5.10.3). */
void bbr3_reset_signals(bbr3* b);

/** UpdateCongestionSignals (5.5.10.3) after its UpdateMaxBw. */
void bbr3_adapt_bounds(bbr3* b);

/** ResetShortTermModel (5.5.10.3). */
void bbr3_reset_shortterm(bbr3* b);

/** CheckStartupHighLoss (5.3.1.3). It only marks the pipe as full:
 * CheckStartupDone leaves STARTUP. */
void bbr3_check_startup_loss(bbr3* b, const drate_sample* rs);

/** Loss recovery ends with the ACK of a packet sent after it began (RFC 9002
 * 7.3.2), and cwnd returns to the last known good one (5.6.4.4). */
void bbr3_end_recovery(bbr3* b, const drate_sample* rs);

/* ---- bbr3_state.c ---- */

/** ResetFullBW (5.3.1.2) with rate as the new baseline. */
void bbr3_reset_full_bw(bbr3* b, u64 rate);

/* ---- bbr3_probe.c ---- */

/** StartProbeBW_DOWN (5.3.3.9). */
void bbr3_start_down(bbr3* b, const drate* d, u64 now_us);

/** StartProbeBW_REFILL (5.3.3.9). */
void bbr3_start_refill(bbr3* b, const drate* d);

/** UpdateProbeBWCyclePhase (5.3.3.9), with AdaptLongTermModel. */
void bbr3_update_cycle(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n);

/* ---- bbr3_wait.c ---- */

/** PickProbeWait (5.3.3.8.3): 0 or 1 round counts as waited already; 2 to
 * 3 s. */
void bbr3_pick_wait(bbr3* b);

/** The conditions of IsTimeToProbeBW (5.3.3.8.3). */
int bbr3_time_to_probe(const bbr3* b, u64 now_us);

#endif
