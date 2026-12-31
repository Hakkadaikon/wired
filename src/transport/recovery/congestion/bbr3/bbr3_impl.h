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
 * (5.5.10.3). A step without has_data has no prior_delivered (it reads 0),
 * so it ends neither. */
static inline int bbr3_sent_since(const drate_sample* rs, u64 delivered) {
  return rs->has_data && rs->prior_delivered >= delivered;
}

/* Order on every ACK (UpdateOnACK, 5.2.3):
 *  1. UpdateLatestDeliverySignals: sets loss_round_start for step 3.
 *  2. bbr3_update_max_bw: sets round_start for all that follows.
 *  3. The rest of UpdateCongestionSignals: the short-term bounds, at the
 *     end of a loss round; they start from the new max_bw.
 *  4. bbr3_update_extra_acked: uses the bw of the step before. Not to be
 *     skipped: a round start it misses leaves an old slot in the window.
 *  5. The state checks: full pipe, STARTUP, DRAIN, PROBE_BW.
 *  6. bbr3_update_min_rtt: probe_rtt_cwnd needs the old bw and the old
 *     min_rtt. The first sample also sets the initial pacing rate.
 *  7. CheckProbeRTT: uses min_rtt_expired from step 6.
 *  8. AdvanceLatestDeliverySignals: after every reader of the round's
 *     bw_latest, inflight_latest and loss_events_in_round.
 *  9. bbr3_bound_bw: the new bw, from max_bw and the bounds of step 3.
 * 10. bbr3_update_control: the new state's gains and caps on the new bw. */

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

#endif
