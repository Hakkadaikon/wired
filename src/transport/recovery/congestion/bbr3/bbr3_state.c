#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* The state machine outside PROBE_BW, draft-ietf-ccwg-bbr-07 5.2.3, 5.3.1,
 * 5.3.2, 5.3.4, 5.4.1. */

#define BBR3_FULL_BW_ROUNDS 3u        /* 5.3.1.2 */
#define BBR3_DRAIN_ROUNDS 3u          /* 5.3.2 */
#define BBR3_PROBE_RTT_TIME_US 200000 /* ProbeRTTDuration (2.16.2) */

void bbr3_reset_full_bw(bbr3* b, u64 rate) {
  b->full_bw       = rate;
  b->full_bw_count = 0;
  b->full_bw_now   = 0;
}

static int bbr3_full_bw_due(const bbr3* b, const drate_sample* rs) {
  return b->round_start && !b->full_bw_now && !rs->app_limited;
}

/* CheckFullBWReached (5.3.1.2). */
static void bbr3_check_full_bw(bbr3* b, const drate_sample* rs) {
  if (!bbr3_full_bw_due(b, rs)) {
    return;
  }
  if (rs->rate * 4 >= b->full_bw * 5) { /* grew by 25% */
    bbr3_reset_full_bw(b, rs->rate);
    return;
  }
  b->full_bw_count++;
  b->full_bw_now = b->full_bw_count >= BBR3_FULL_BW_ROUNDS;
  b->full_bw_reached |= b->full_bw_now;
}

/* CheckStartupDone (5.3.1.1) and EnterDrain (5.3.2). */
static void bbr3_check_startup(bbr3* b, const drate_sample* rs) {
  bbr3_check_startup_loss(b, rs);
  if (b->state == BBR3_STARTUP && b->full_bw_reached) {
    b->state             = BBR3_DRAIN;
    b->drain_start_round = b->round_count;
  }
}

static int bbr3_drained(const bbr3* b, u64 inflight) {
  return inflight <= bbr3_inflight(b, b->bw, 100) ||
         b->round_count - b->drain_start_round > BBR3_DRAIN_ROUNDS;
}

/* CheckDrainDone (5.3.2). */
static void bbr3_check_drain(bbr3* b, const drate* d, const bbr3_now* n) {
  if (b->state == BBR3_DRAIN && bbr3_drained(b, n->inflight)) {
    bbr3_start_down(b, d, n->now_us);
  }
}

/* ExitProbeRTT (5.3.4.4). The pipe is below its BDP already, so DOWN has
 * nothing to do but start the cycle's clock. */
static void bbr3_exit_probe_rtt(bbr3* b, const drate* d, u64 now_us) {
  bbr3_reset_shortterm(b);
  b->state = BBR3_STARTUP;
  if (b->full_bw_reached) {
    bbr3_start_down(b, d, now_us);
    b->state = BBR3_PROBE_CRUISE;
  }
}

/* CheckProbeRTTDone (5.3.4.3). */
static void bbr3_check_probe_rtt_done(bbr3* b, const drate* d, u64 now_us) {
  if (b->probe_rtt_done_us != 0 && now_us > b->probe_rtt_done_us) {
    b->min_rtt_stamp_us = now_us;
    bbr3_restore_cwnd(b);
    bbr3_exit_probe_rtt(b, d, now_us);
  }
}

/* The first half of HandleProbeRTT: wait for the pipe to empty. */
static void bbr3_probe_rtt_drain(bbr3* b, const drate* d, const bbr3_now* n) {
  if (n->inflight <= bbr3_probe_rtt_cwnd(b)) {
    b->probe_rtt_done_us    = n->now_us + BBR3_PROBE_RTT_TIME_US;
    b->probe_rtt_round_done = 0;
    bbr3_start_round(b, d);
  }
}

/* The second half: wait for the 200 ms and a round. */
static void bbr3_probe_rtt_hold(bbr3* b, const drate* d, u64 now_us) {
  b->probe_rtt_round_done |= b->round_start;
  if (b->probe_rtt_round_done) {
    bbr3_check_probe_rtt_done(b, d, now_us);
  }
}

/* HandleProbeRTT (5.3.4.3). */
static void bbr3_handle_probe_rtt(bbr3* b, drate* d, const bbr3_now* n) {
  drate_mark_limited(d, n->inflight); /* low rates are our own doing */
  if (b->probe_rtt_done_us == 0) {
    bbr3_probe_rtt_drain(b, d, n);
  } else {
    bbr3_probe_rtt_hold(b, d, n->now_us);
  }
}

static int bbr3_probe_rtt_due(const bbr3* b) {
  return b->state != BBR3_PROBE_RTT && b->min_rtt_expired && !b->idle_restart;
}

/* CheckProbeRTT (5.3.4.3). */
static void bbr3_check_probe_rtt(
    bbr3* b, drate* d, const drate_sample* rs, const bbr3_now* n) {
  if (bbr3_probe_rtt_due(b)) {
    bbr3_save_cwnd(b); /* reads the old state */
    b->state                = BBR3_PROBE_RTT;
    b->probe_rtt_done_us    = 0;
    b->is_bw_probe_stopping = 1;
    bbr3_start_round(b, d);
  }
  if (b->state == BBR3_PROBE_RTT) {
    bbr3_handle_probe_rtt(b, d, n);
  }
  b->idle_restart &= rs->delivered == 0;
}

/* UpdateModelAndState and UpdateControlParameters. The comments give the
 * reasons for the order. */
void bbr3_on_ack(bbr3* b, drate* d, const drate_sample* rs, const bbr3_now* n) {
  bbr3_update_latest(b, d, rs); /* sets loss_round_start */
  bbr3_update_max_bw(b, d, rs); /* sets round_start */
  bbr3_adapt_bounds(b);
  /* On every ACK: a round start it misses leaves an old slot in the
   * window. It uses the bw of the step before. */
  bbr3_update_extra_acked(b, rs, n->now_us);
  bbr3_check_full_bw(b, rs);
  bbr3_check_startup(b, rs);
  bbr3_check_drain(b, d, n);
  bbr3_update_cycle(b, d, rs, n);
  /* Sets min_rtt_expired. The cap for PROBE_RTT needs the bw of the step
   * before and the min_rtt that expired. */
  bbr3_update_min_rtt(b, rs, n->now_us);
  bbr3_check_probe_rtt(b, d, rs, n);
  bbr3_advance_latest(b, rs); /* after all readers of the round's signals */
  bbr3_bound_bw(b);
  /* After the check of STARTUP's losses, which needs in_recovery, and
   * before the caps on cwnd. */
  bbr3_end_recovery(b, rs);
  bbr3_update_control(b, d, rs);
}

static void bbr3_restart_idle(bbr3* b, const drate* d, u64 now_us) {
  b->idle_restart         = 1;
  b->extra_acked_start_us = now_us;
  if (bbr3_in_probe_bw(b)) {
    bbr3_set_pacing(b, 100);
  } else if (b->state == BBR3_PROBE_RTT) {
    bbr3_check_probe_rtt_done(b, d, now_us);
  }
}

/* HandleRestartFromIdle (5.4.1). */
void bbr3_on_send(bbr3* b, const drate* d, const bbr3_now* n) {
  if (n->inflight == 0 && d->app_limited) {
    bbr3_restart_idle(b, d, n->now_us);
  }
}

void bbr3_note_cwnd_limited(bbr3* b) { b->is_cwnd_limited |= 1; }
