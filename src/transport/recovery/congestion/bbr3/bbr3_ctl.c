#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* The control parameters, draft-ietf-ccwg-bbr-07 5.6. */

/* Which long-term bound caps cwnd (5.6.4.7). */
enum { BBR3_CAP_NONE, BBR3_CAP_LONGTERM, BBR3_CAP_HEADROOM };

typedef struct {
  u16 pacing_gain, cwnd_gain; /* percent */
  u8  cap;
} bbr3_control;

/* The table of 5.6.1; DRAIN has no long-term cap, as in the pseudocode of
 * 5.6.4.7. */
static const bbr3_control bbr3_controls[] = {
    [BBR3_STARTUP]      = {277, 200, BBR3_CAP_NONE},
    [BBR3_DRAIN]        = {50, 200, BBR3_CAP_NONE},
    [BBR3_PROBE_DOWN]   = {90, 200, BBR3_CAP_LONGTERM},
    [BBR3_PROBE_CRUISE] = {100, 200, BBR3_CAP_HEADROOM},
    [BBR3_PROBE_REFILL] = {100, 200, BBR3_CAP_LONGTERM},
    [BBR3_PROBE_UP]     = {125, 225, BBR3_CAP_LONGTERM},
    [BBR3_PROBE_RTT]    = {100, BBR3_PROBE_RTT_GAIN, BBR3_CAP_HEADROOM},
};

/* Every field not named starts at 0, false or None (5.2.1). */
void bbr3_init(bbr3* b, u64 now_us, u64 init_cwnd, u64 mss, u32 seed) {
  *b = (bbr3){
      .state                  = BBR3_STARTUP,
      .cwnd                   = init_cwnd,
      .init_cwnd              = init_cwnd,
      .mss                    = (u32)mss,
      .rng                    = seed | 1,
      .min_rtt_us             = BBR3_INF,
      .min_rtt_stamp_us       = now_us,
      .probe_rtt_cwnd         = BBR3_INF,
      .extra_acked_start_us   = now_us,
      .bw_shortterm           = BBR3_INF,
      .inflight_shortterm     = BBR3_INF,
      .inflight_longterm      = BBR3_INF,
      .probe_up_acked_per_inc = BBR3_INF};
  bbr3_init_pacing(b, 1000); /* 5.6.2: 1 ms until there is an RTT */
}

void bbr3_set_mss(bbr3* b, u64 mss) { b->mss = (u32)mss; }

u64 bbr3_cwnd(const bbr3* b) { return b->cwnd; }

u64 bbr3_pacing_bps(const bbr3* b) { return b->pacing_bps; }

u64 bbr3_bw(const bbr3* b) { return b->bw; }

u64 bbr3_volume(u64 bw, u64 us) {
  if (bw > BBR3_INF / u64_max(us, 1)) {
    return BBR3_INF / 1000000;
  }
  return bw * us / 1000000;
}

void bbr3_init_pacing(bbr3* b, u64 rtt_us) {
  u64 gain      = bbr3_controls[BBR3_STARTUP].pacing_gain;
  b->pacing_bps = b->init_cwnd * gain * 10000 / rtt_us;
}

/* A rate of 0 means no bandwidth sample yet, and would stop the flow. */
static int bbr3_rate_applies(const bbr3* b, u64 rate) {
  return rate != 0 && (b->full_bw_reached || rate > b->pacing_bps);
}

/* 99: PacingMarginPercent is 1. */
void bbr3_set_pacing(bbr3* b, u32 gain) {
  u64 rate = b->bw * gain * 99 / 10000;
  if (bbr3_rate_applies(b, rate)) {
    b->pacing_bps = rate;
  }
}

u64 bbr3_bdp_multiple(const bbr3* b, u64 bw, u32 gain) {
  if (b->min_rtt_us == BBR3_INF) {
    return b->init_cwnd;
  }
  return bbr3_volume(bw, b->min_rtt_us) * gain / 100;
}

u64 bbr3_send_quantum(const bbr3* b) {
  return u64_max(u64_min(b->pacing_bps / 1000, 65536), 2 * (u64)b->mss);
}

/* QuantizationBudget (5.6.4.2); the offload budget is the send quantum
 * (5.5.8.2). */
static u64 bbr3_quantize(const bbr3* b, u64 inflight) {
  inflight = u64_max(inflight, bbr3_send_quantum(b));
  inflight = u64_max(inflight, bbr3_min_pipe(b));
  return b->state == BBR3_PROBE_UP ? inflight + 2 * (u64)b->mss : inflight;
}

u64 bbr3_inflight(const bbr3* b, u64 bw, u32 gain) {
  return bbr3_quantize(b, bbr3_bdp_multiple(b, bw, gain));
}

/* UpdateMaxInflight (5.6.4.2). */
static u64 bbr3_max_inflight(const bbr3* b) {
  u32 gain = bbr3_controls[b->state].cwnd_gain;
  return bbr3_quantize(b, bbr3_bdp_multiple(b, b->bw, gain) + b->extra_acked);
}

u64 bbr3_headroom(const bbr3* b) {
  u64 lt = b->inflight_longterm;
  if (lt == BBR3_INF) {
    return BBR3_INF;
  }
  /* The bound itself can be below one packet. */
  return u64_max(
      lt - u64_min(lt, u64_max(b->mss, lt * 15 / 100)), bbr3_min_pipe(b));
}

u64 bbr3_probe_rtt_cwnd(const bbr3* b) {
  u64 cwnd = bbr3_bdp_multiple(b, b->bw, BBR3_PROBE_RTT_GAIN);
  return u64_max(u64_min(cwnd, b->probe_rtt_cwnd), bbr3_min_pipe(b));
}

/* 1 while cwnd is not the last known good one. */
static int bbr3_cwnd_modulated(const bbr3* b) {
  return b->in_recovery || b->state == BBR3_PROBE_RTT;
}

void bbr3_save_cwnd(bbr3* b) {
  b->prior_cwnd =
      bbr3_cwnd_modulated(b) ? u64_max(b->prior_cwnd, b->cwnd) : b->cwnd;
}

void bbr3_restore_cwnd(bbr3* b) { b->cwnd = u64_max(b->cwnd, b->prior_cwnd); }

/* Before the pipe was full: grow to max_inflight, and past it while too
 * little was delivered to trust the model (5.6.4.6). */
static int bbr3_may_grow(const bbr3* b, const drate* d, u64 max_inflight) {
  return b->cwnd < max_inflight || d->delivered < b->init_cwnd;
}

/* The first half of SetCwnd (5.6.4.6). */
static void bbr3_grow_cwnd(bbr3* b, const drate* d, u64 newly_acked) {
  u64 max_inflight = bbr3_max_inflight(b);
  if (b->full_bw_reached) {
    b->cwnd = u64_min(b->cwnd + newly_acked, max_inflight);
  } else if (bbr3_may_grow(b, d, max_inflight)) {
    b->cwnd += newly_acked;
  }
  b->cwnd = u64_max(b->cwnd, bbr3_min_pipe(b));
}

/* BoundCwndForProbeRTT (5.6.4.5). */
static void bbr3_cap_probe_rtt(bbr3* b) {
  if (b->state == BBR3_PROBE_RTT) {
    b->cwnd = u64_min(b->cwnd, bbr3_probe_rtt_cwnd(b));
  }
}

/* BoundCwndForModel (5.6.4.7). */
static void bbr3_cap_model(bbr3* b) {
  const u64 caps[] = {
      [BBR3_CAP_NONE]     = BBR3_INF,
      [BBR3_CAP_LONGTERM] = b->inflight_longterm,
      [BBR3_CAP_HEADROOM] = bbr3_headroom(b)};
  u64 cap = u64_min(caps[bbr3_controls[b->state].cap], b->inflight_shortterm);
  b->cwnd = u64_min(b->cwnd, u64_max(cap, bbr3_min_pipe(b)));
}

void bbr3_update_control(bbr3* b, const drate* d, const drate_sample* rs) {
  bbr3_set_pacing(b, bbr3_controls[b->state].pacing_gain);
  bbr3_grow_cwnd(b, d, rs->newly_acked);
  bbr3_cap_probe_rtt(b);
  bbr3_cap_model(b);
}
