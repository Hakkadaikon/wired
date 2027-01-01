#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* The PROBE_BW cycle, draft-ietf-ccwg-bbr-07 5.3.3. */

void bbr3_start_down(bbr3* b, const drate* d, u64 now_us) {
  bbr3_reset_signals(b);
  b->probe_up_acked_per_inc = BBR3_INF;
  bbr3_pick_wait(b);
  b->cycle_us             = now_us;
  b->is_bw_probe_stopping = 1;
  bbr3_start_round(b, d);
  b->state = BBR3_PROBE_DOWN;
}

void bbr3_start_refill(bbr3* b, const drate* d) {
  bbr3_reset_shortterm(b);
  b->bw_probe_up_rounds       = 0;
  b->bw_probe_up_acked        = 0;
  b->prev_probe_precautionary = 0;
  b->is_bw_probe_stopping     = 0;
  bbr3_start_round(b, d);
  b->state = BBR3_PROBE_REFILL;
}

/* RaiseInflightLongtermSlope: twice as many packets each round. */
static void bbr3_raise_slope(bbr3* b) {
  b->probe_up_acked_per_inc = u64_max(b->cwnd >> b->bw_probe_up_rounds, b->mss);
  b->bw_probe_up_rounds     = (u8)u64_min(b->bw_probe_up_rounds + 1u, 30);
}

/* StartProbeBW_UP. */
static void bbr3_start_up(bbr3* b, const drate* d, const drate_sample* rs) {
  bbr3_start_round(b, d);
  bbr3_reset_full_bw(b, rs->rate);
  b->state = BBR3_PROBE_UP;
  bbr3_raise_slope(b);
}

/* 1 if inflight_longterm, through cwnd, holds the flow back. */
static int bbr3_at_longterm(const bbr3* b) {
  return b->is_cwnd_limited && b->cwnd >= b->inflight_longterm;
}

/* ProbeInflightLongtermUpward; inflight_longterm is not BBR3_INF. The full
 * pipe estimator starts again here already: IsTimeToGoDown runs after the
 * bound grew past cwnd and would miss that it held the flow back. Large ACKs
 * raise the bound every time, and the probe would end as a plateau. */
static void bbr3_grow_longterm(bbr3* b, const drate_sample* rs) {
  if (!bbr3_at_longterm(b)) {
    return;
  }
  bbr3_reset_full_bw(b, rs->rate);
  b->inflight_longterm +=
      b->mss *
      u64_div_carry(
          rs->newly_acked, b->probe_up_acked_per_inc, &b->bw_probe_up_acked);
  if (b->round_start) {
    bbr3_raise_slope(b);
  }
}

/* 1 during a recovery with a CE mark. Its ACKs are for packets sent before the
 * response: RS.lost is 0, although their volume was too high. */
static int bbr3_ce_recovery(const bbr3* b) {
  return b->in_recovery && b->episode_ce;
}

static int bbr3_longterm_safe(const bbr3* b, const drate_sample* rs) {
  return b->inflight_longterm != BBR3_INF && !bbr3_too_high(rs) &&
         !bbr3_ce_recovery(b);
}

/* The second half of AdaptLongTermModel: what was sent without much loss
 * raises the bound. */
static void bbr3_raise_longterm(bbr3* b, const drate_sample* rs) {
  if (!bbr3_longterm_safe(b, rs)) {
    return;
  }
  b->inflight_longterm = u64_max(b->inflight_longterm, rs->tx_inflight);
  if (b->state == BBR3_PROBE_UP) {
    bbr3_grow_longterm(b, rs);
  }
}

/* A new cycle for max_bw (5.5.6). */
static void bbr3_next_cycle(bbr3* b, const drate_sample* rs) {
  if (bbr3_in_probe_bw(b) && !rs->app_limited) {
    bbr3_advance_max_bw(b);
  }
}

/* Precautionary probing, acceleration (5.3.3.6). */
static int bbr3_precaution_passed(const bbr3* b) {
  return bbr3_in_probe_bw(b) && b->prev_probe_precautionary &&
         !b->prev_probe_too_high;
}

/* The first half of AdaptLongTermModel: the samples of a probe end one round
 * after it. 1 if the next probe starts at once. */
static int bbr3_probe_samples_end(
    bbr3* b, const drate* d, const drate_sample* rs) {
  b->check_probe_loss     = 0;
  b->is_bw_probe_stopping = 0;
  bbr3_next_cycle(b, rs);
  if (!bbr3_precaution_passed(b)) {
    return 0;
  }
  bbr3_start_refill(b, d);
  return 1;
}

static int bbr3_samples_due(const bbr3* b) {
  return b->is_bw_probe_stopping && b->round_start;
}

/* AdaptLongTermModel: 1 if it decided a transition. */
static int bbr3_adapt_longterm(
    bbr3* b, const drate* d, const drate_sample* rs) {
  if (bbr3_samples_due(b) && bbr3_probe_samples_end(b, d, rs)) {
    return 1;
  }
  bbr3_raise_longterm(b, rs);
  return 0;
}

/* IsTimeToCruise. */
static int bbr3_time_to_cruise(const bbr3* b, u64 inflight) {
  return inflight <= bbr3_headroom(b) &&
         inflight <= bbr3_inflight(b, b->max_bw, 100);
}

/* Precautionary probing, deceleration (5.3.3.6). inflight has to reach the
 * bound between two ACKs: what this ACK took away counts, and so does a rest
 * too small for a packet. cwnd is at most the bound, so C.inflight as the
 * ACK leaves it would never get there. Bytes lost in the same step are not
 * added back, so the exit can come one ACK late. */
static int bbr3_probe_risky(
    const bbr3* b, const drate_sample* rs, const bbr3_now* n) {
  return b->prev_probe_too_high &&
         n->inflight + rs->newly_acked + b->mss > b->inflight_longterm;
}

/* IsTimeToGoDown. */
static int bbr3_time_to_go_down(
    bbr3* b, const drate_sample* rs, const bbr3_now* n) {
  if (bbr3_probe_risky(b, rs, n)) {
    b->prev_probe_precautionary = 1;
    return 1;
  }
  if (bbr3_at_longterm(b)) {
    bbr3_reset_full_bw(b, rs->rate);
  }
  return b->full_bw_now;
}

/* What each state does on an ACK. */
typedef void (*bbr3_phase)(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n);

static void bbr3_in_cruise(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  (void)rs;
  if (bbr3_time_to_probe(b, n->now_us)) {
    bbr3_start_refill(b, d);
  }
}

static void bbr3_in_down(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  bbr3_in_cruise(b, d, rs, n);
  if (b->state == BBR3_PROBE_DOWN && bbr3_time_to_cruise(b, n->inflight)) {
    b->state = BBR3_PROBE_CRUISE;
  }
}

static void bbr3_in_refill(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  (void)n;
  if (b->round_start) {
    b->check_probe_loss = 1;
    bbr3_start_up(b, d, rs);
  }
}

static void bbr3_in_up(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  if (bbr3_time_to_go_down(b, rs, n)) {
    b->prev_probe_too_high = 0; /* no high loss yet */
    bbr3_start_down(b, d, n->now_us);
  }
}

static const bbr3_phase bbr3_phases[] = {
    [BBR3_PROBE_DOWN]   = bbr3_in_down,
    [BBR3_PROBE_CRUISE] = bbr3_in_cruise,
    [BBR3_PROBE_REFILL] = bbr3_in_refill,
    [BBR3_PROBE_UP]     = bbr3_in_up,
};

/* 1 if this ACK may still move the cycle on. */
static int bbr3_phase_open(bbr3* b, const drate* d, const drate_sample* rs) {
  return b->full_bw_reached && !bbr3_adapt_longterm(b, d, rs) &&
         bbr3_in_probe_bw(b);
}

void bbr3_update_cycle(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  if (bbr3_phase_open(b, d, rs)) {
    bbr3_phases[b->state](b, d, rs, n);
  }
}
