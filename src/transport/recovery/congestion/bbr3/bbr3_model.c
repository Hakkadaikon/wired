#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* The network path model, draft-ietf-ccwg-bbr-07 5.5. */

void bbr3_start_round(bbr3* b, const drate* d) {
  b->next_round_delivered = d->delivered;
}

/* UpdateRound (5.5.1). */
static void bbr3_update_round(bbr3* b, const drate* d, const drate_sample* rs) {
  b->round_start = (u8)bbr3_sent_since(rs, b->next_round_delivered);
  if (b->round_start) {
    bbr3_start_round(b, d);
    b->round_count++;
    b->rounds_since_probe_up++;
    b->is_cwnd_limited = (b->is_cwnd_limited & 1) << 1;
  }
}

/* 5.5.4: an app-limited rate only proves that the path is at least that
 * fast. */
static int bbr3_rate_counts(const bbr3* b, const drate_sample* rs) {
  return rs->rate != 0 && (rs->rate >= b->max_bw || !rs->app_limited);
}

void bbr3_update_max_bw(bbr3* b, const drate* d, const drate_sample* rs) {
  bbr3_update_round(b, d, rs);
  if (bbr3_rate_counts(b, rs)) {
    b->bw_filter[0] = u64_max(b->bw_filter[0], rs->rate);
    b->max_bw       = u64_max(b->bw_filter[0], b->bw_filter[1]);
  }
}

/* max_bw stays until the next sample: a cycle without one must not make it
 * 0. The two slots stand for BBR.cycle_count. */
void bbr3_advance_max_bw(bbr3* b) {
  b->bw_filter[1] = b->bw_filter[0];
  b->bw_filter[0] = 0;
}

/* An RTT of 0 is below the clock's resolution, not a sample (5.6.2: "the
 * first non-zero RTT sample"). */
static int bbr3_rtt_valid(const drate_sample* rs) {
  return rs->rtt_us != 0 && rs->rtt_us != BBR3_INF;
}

static int bbr3_rtt_counts(const bbr3* b, const drate_sample* rs) {
  return bbr3_rtt_valid(rs) &&
         (rs->rtt_us < b->min_rtt_us || b->min_rtt_expired);
}

static void bbr3_take_rtt(bbr3* b, u64 rtt_us, u64 now_us) {
  if (b->min_rtt_us == BBR3_INF) {
    bbr3_init_pacing(b, rtt_us);
  }
  b->min_rtt_us       = rtt_us;
  b->min_rtt_stamp_us = now_us;
}

/* Without a sample there is nothing to expire: a path can be older than the
 * window when its first ACK arrives, and must not start in PROBE_RTT. */
static int bbr3_min_rtt_old(const bbr3* b, u64 now_us) {
  return b->min_rtt_us != BBR3_INF &&
         now_us > b->min_rtt_stamp_us + BBR3_MIN_RTT_WIN_US;
}

void bbr3_update_min_rtt(bbr3* b, const drate_sample* rs, u64 now_us) {
  b->min_rtt_expired = (u8)bbr3_min_rtt_old(b, now_us);
  if (b->min_rtt_expired) {
    b->probe_rtt_cwnd = bbr3_bdp_multiple(b, b->bw, BBR3_PROBE_RTT_GAIN);
  }
  if (bbr3_rtt_counts(b, rs)) {
    bbr3_take_rtt(b, rs->rtt_us, now_us);
  }
}

/* Bytes acknowledged beyond bw over the current interval; an interval that
 * fell to bw or below starts again. */
static u64 bbr3_extra_sample(bbr3* b, u64 newly_acked, u64 now_us) {
  u64 expected = bbr3_volume(b->bw, now_us - b->extra_acked_start_us);
  if (b->extra_acked_delivered <= expected) {
    b->extra_acked_delivered = 0;
    b->extra_acked_start_us  = now_us;
    expected                 = 0;
  }
  b->extra_acked_delivered += newly_acked;
  return u64_min(b->extra_acked_delivered - expected, b->cwnd);
}

static u64 bbr3_extra_window(const bbr3* b) {
  u64 m = 0;
  for (usz i = 0; i < BBR3_EXTRA_ACKED_ROUNDS; i++) {
    m = u64_max(m, b->extra_acked_filter[i]);
  }
  return m;
}

static void bbr3_extra_forget(bbr3* b) {
  for (usz i = 0; i < BBR3_EXTRA_ACKED_ROUNDS; i++) {
    b->extra_acked_filter[i] = 0;
  }
}

/* A round that starts takes over the slot of the one that leaves the
 * window. Before the pipe was full the window is one round, so the other
 * slots go too: none of them may count once it is. */
static void bbr3_extra_next_round(bbr3* b, u32* slot) {
  if (!b->round_start) {
    return;
  }
  *slot = 0;
  if (!b->full_bw_reached) {
    bbr3_extra_forget(b);
  }
}

void bbr3_update_extra_acked(bbr3* b, const drate_sample* rs, u64 now_us) {
  u32* slot  = &b->extra_acked_filter[b->round_count % BBR3_EXTRA_ACKED_ROUNDS];
  u64  extra = bbr3_extra_sample(b, rs->newly_acked, now_us);
  bbr3_extra_next_round(b, slot);
  *slot          = (u32)u64_min(u64_max(extra, *slot), ~(u32)0);
  b->extra_acked = b->full_bw_reached ? bbr3_extra_window(b) : *slot;
}

void bbr3_bound_bw(bbr3* b) { b->bw = u64_min(b->max_bw, b->bw_shortterm); }
