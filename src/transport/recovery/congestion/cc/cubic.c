#include "transport/recovery/congestion/cc/cubic.h"

#include "common/bytes/util/num.h"

/* Digit-by-digit integer cube root (Hacker's Delight 11-2 shape). */
static u64 icbrt(u64 x) {
  u64 y = 0;
  for (int s = 63; s >= 0; s -= 3) {
    u64 b;
    y = 2 * y;
    b = 3 * y * (y + 1) + 1;
    if ((x >> s) >= b) {
      x -= b << s;
      y++;
    }
  }
  return y;
}

u64 cubic_k_ms(u64 gap_mseg) { return icbrt(gap_mseg * 2500000u); }

/* |t - K| capped so the cube fits i64 (100s past K is far beyond any real
 * epoch between losses at these window sizes). */
#define CUBIC_D_CAP 100000

/* C * m^3 rounded to the nearest segment (C/1e9 folded to 1/2.5e9).
 * Rounding, not truncation: the concave side must reach exactly
 * beta * W_max at t = 0 despite K itself being a truncated cube root. */
static u64 cubic_mag(u64 m) {
  if (m > CUBIC_D_CAP) {
    m = CUBIC_D_CAP;
  }
  return (m * m * m + 1250000000u) / 2500000000u;
}

static i64 cubic_term(i64 d) {
  u64 t = cubic_mag((u64)(d < 0 ? -d : d));
  return d < 0 ? -(i64)t : (i64)t;
}

u64 cubic_w(u64 t_ms, u64 k_ms, u64 w_max_seg) {
  i64 w = (i64)w_max_seg + cubic_term((i64)t_ms - (i64)k_ms);
  return w > 0 ? (u64)w : 0;
}

u64 cubic_wmax_fastconv(u64 w_seg, u64 prev_wmax_seg) {
  if (w_seg < prev_wmax_seg) {
    return w_seg * 17 / 20;
  }
  return w_seg;
}

/* RFC 9438 4.3 Figure 4, in bytes: W_est += alpha * SMSS * acked / cwnd.
 * alpha is 3 * (1 - beta) / (1 + beta) = 9/17 until W_est is back at the
 * window the last loss cut (cwnd_prior), then 1 -- Reno's own increase. */
static void cubic_west_grow(cc* c, u64 acked) {
  u64 alpha17 = (c->w_est >= c->cwnd_prior) ? 17 : 9;
  c->w_est +=
      u64_div_carry(c->mss * acked * alpha17, 17 * c->cwnd, &c->west_rem);
}

/* RFC 9438 4.8 / 4.10: slow start ended with no loss to set the curve (after
 * persistent congestion, or a HyStart++ exit): it starts at the present
 * window, K = 0. */
static void cubic_start(cc* c, u64 now) {
  c->w_max_seg = c->cwnd / c->mss;
  c->k_ms      = 0;
  c->epoch_ms  = now;
  c->w_est     = c->cwnd;
  c->grow_rem  = 0;
  c->west_rem  = 0;
}

/* RFC 9438 4.4 / 4.5: move cwnd up by (target - cwnd) / cwnd per byte acked,
 * so one ACK for a full window reaches the target, and a window of per-packet
 * ACKs covers about 63 % of the way. The part under one byte is carried over,
 * or single-packet ACKs would lose a slow climb to rounding. */
static void cubic_step(cc* c, u64 target, u64 acked) {
  u64 gap = u64_max(target, c->cwnd) - c->cwnd;
  c->cwnd += u64_div_carry(gap * acked, c->cwnd, &c->grow_rem);
}

/* RFC 9438 4.2 / 4.3: step cwnd towards the curve one RTT ahead of `now`, at
 * most 1.5 cwnd, or onto W_est where that is higher (the Reno-friendly
 * region: with a small window or a short RTT the curve alone takes seconds to
 * regain a segment). An ACK for more than a window counts as one window, or
 * it would pass the target. */
void cc_cubic_grow(cc* c, u64 acked, u64 now) {
  u64 t;
  acked = u64_min(acked, c->cwnd);
  if (c->k_ms == CC_NO_CURVE) {
    cubic_start(c, now);
  }
  cubic_west_grow(c, acked);
  t = now + c->srtt_ms - c->epoch_ms;
  t = cubic_w(t, c->k_ms, c->w_max_seg) * c->mss;
  cubic_step(c, u64_min(t, c->cwnd * 3 / 2), acked);
  c->cwnd = u64_max(c->cwnd, c->w_est);
}
