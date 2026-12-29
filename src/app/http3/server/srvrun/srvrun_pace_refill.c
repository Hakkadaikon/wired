#include "app/http3/server/srvrun/srvrun_impl.h"

/* The pacer's token bucket over time: its rate, its clock, and when it holds
 * enough; srvrun_pace.c spends the tokens. */

/* Bytes per ms the pacer refills at: BBR paces at its own model's
 * pacing_gain% x btl_bw (falling back to the generic formula until the
 * first bandwidth sample); Reno/Cubic at RFC 9002 7.7's 1.25 * cwnd /
 * srtt. Callers guarantee srtt_ms != 0. */
static u64 srvrun_pace_rate_raw(const srvrun_pth* p) {
  if (p->cc.algo == CC_ALGO_BBR && p->cc.bbr.btl_bw) {
    return bbr_pacing_gain_pct(&p->cc.bbr) * p->cc.bbr.btl_bw / 100;
  }
  return 5 * p->cc.cwnd / (4 * p->srtt_ms);
}

/* Floored at 1 B/ms so a degenerate estimate can never stall the refill
 * entirely (the tokens would otherwise never accumulate again). */
static u64 srvrun_pace_rate(const srvrun_pth* p) {
  return u64_max(srvrun_pace_rate_raw(p), 1);
}

u64 srvrun_step_us(const srvrun_step_ctx* ctx) {
  const wired_srvrun_env* env = ctx->cfg->env;
  return ctx->now_ms * 1000 +
         (ctx->now_ms == env->step_now_ms ? env->step_sub_us : 0);
}

/* The step of p's clock, us: a ms, halved while half a bucket fills in less.
 * With one step of a ms a bucket of ten packets caps the rate at 96 Mbit/s;
 * with half a bucket per step a pass that comes a step late loses nothing, up
 * to the 384 Mbit/s at which the shortest step fills half a bucket. A step at
 * all, not every us: a pass then sends several packets in one go, and
 * the wakes of many connections fall on the same instants, since each step
 * divides the longer ones. */
static u64 srvrun_pace_grain_us(const srvrun_pth* p) {
  u64 half = SRVRUN_PACE_BURST * 500 / srvrun_pace_rate(p);
  u64 us   = 1000;
  while (us > half && us > SRVRUN_PACE_GRAIN_MIN_US) {
    us /= 2;
  }
  return us;
}

/* The us since the last refill that can still add something: what fills the
 * bucket and pays the whole debt is enough, so no idle time overflows the
 * product with the rate. None if now_us is before the last refill, which a
 * longer step after the rate fell may make it. */
static u64 srvrun_pace_elapsed_us(const srvrun_pth* p, u64 now_us) {
  u64 most =
      (SRVRUN_PACE_BURST + p->pace_debt) * 1000 / srvrun_pace_rate(p) + 1;
  return now_us > p->pace_refill_us ? u64_min(now_us - p->pace_refill_us, most)
                                    : 0;
}

/* The uncapped balance after refilling for the wall time since the last
 * refill. pace_refill_us == 0 means "never refilled": a full bucket, so the
 * very first paced pass is not stalled (the real monotonic clock is never 0
 * -- only a fresh connection carries the 0 stamp). */
static u64 srvrun_pace_new_tokens(const srvrun_pth* p, u64 now_us) {
  if (!p->pace_refill_us) {
    return SRVRUN_PACE_BURST;
  }
  return p->pace_tokens +
         srvrun_pace_elapsed_us(p, now_us) * srvrun_pace_rate(p) / 1000;
}

/* Advance the token bucket by the wall time since the last refill, capped
 * at the burst ceiling; what does not fit pays off the debt. Run by every pump
 * pass (srvrun_pump_sess) and every ring-datagram check (srvrun_dg_refill_held)
 * -- repeated calls within one step of the clock (srvrun_pace_grain_us) add
 * nothing, so a frozen-time pass never sends past one bucket. */
void srvrun_pace_refill_at(srvrun_pth* p, u64 now_us) {
  u64 t, over;
  if (!p->srtt_ms) {
    return; /* unpaced until the first RTT sample */
  }
  now_us -= now_us % srvrun_pace_grain_us(p);
  t    = srvrun_pace_new_tokens(p, now_us);
  over = u64_max(t, SRVRUN_PACE_BURST) - SRVRUN_PACE_BURST;
  p->pace_debt -= u64_min(p->pace_debt, over);
  p->pace_tokens    = t - over;
  p->pace_refill_us = u64_max(p->pace_refill_us, now_us);
}

void srvrun_pace_refill(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_pace_refill_at(&c->pth[c->l.txp], srvrun_step_us(ctx));
}

u64 srvrun_pace_tokens_at_us(const srvrun_pth* p, u64 need) {
  u64 rate  = srvrun_pace_rate(p);
  u64 grain = srvrun_pace_grain_us(p);
  u64 at    = p->pace_refill_us;
  if (p->pace_tokens >= need) {
    return at;
  }
  at += ((need - p->pace_tokens) * 1000 + rate - 1) / rate;
  return (at + grain - 1) / grain * grain;
}
