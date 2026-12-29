#include "app/http3/server/srvrun/srvrun_impl.h"

static u64  srvrun_pace_rate_raw(const srvrun_pth* p);
static u64  srvrun_pace_rate(const srvrun_pth* p);
static u64  srvrun_pace_new_tokens(const srvrun_pth* p, u64 now_ms);
static void srvrun_pace_refill_at(srvrun_pth* p, u64 now_ms);
static int  srvrun_dg_must_wait(const srvrun_conn* c, usz len);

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

#ifdef SRVRUN_PACE_FINE
static u64 srvrun_pace_now_us(void) {
  i64 ts[2] = {0, 0};
  (void)wired_arch_clock_gettime(1, ts); /* CLOCK_MONOTONIC */
  return (u64)ts[0] * 1000000 + (u64)ts[1] / 1000;
}
#endif

/* The uncapped balance after refilling for the wall time since the last
 * refill. pace_refill_ms == 0 means "never refilled": a full bucket, so the
 * very first paced pass is not stalled (real monotonic now_ms is never 0 --
 * only a fresh connection carries the 0 stamp). */
static u64 srvrun_pace_new_tokens(const srvrun_pth* p, u64 now_ms) {
  if (!p->pace_refill_ms) {
    return SRVRUN_PACE_BURST;
  }
#ifdef SRVRUN_PACE_FINE
  if (p->pace_refill_us) {
    return p->pace_tokens + (srvrun_pace_now_us() - p->pace_refill_us) *
                                srvrun_pace_rate(p) / 1000;
  }
#endif
  return p->pace_tokens + (now_ms - p->pace_refill_ms) * srvrun_pace_rate(p);
}

/* What the bucket of p holds at most, and so the longest burst: at a high rate
 * more than ten packets go out in one ms of the clock. */
static u64 srvrun_pace_cap(const srvrun_pth* p) {
  return u64_max(SRVRUN_PACE_BURST, SRVRUN_PACE_TICKS * srvrun_pace_rate(p));
}

/* Advance the token bucket by the wall time since the last refill, capped
 * at the burst ceiling; what does not fit pays off the debt. Run by every pump
 * pass (srvrun_pump_sess) and every ring-datagram check (srvrun_dg_refill_held)
 * -- repeated calls at one now_ms add nothing, so a frozen-time pass never
 * sends past one bucket. */
static void srvrun_pace_refill_at(srvrun_pth* p, u64 now_ms) {
  u64 t, over, cap;
  if (!p->srtt_ms) {
    return; /* unpaced until the first RTT sample */
  }
  t    = srvrun_pace_new_tokens(p, now_ms);
  cap  = srvrun_pace_cap(p);
  over = u64_max(t, cap) - cap;
  p->pace_debt -= u64_min(p->pace_debt, over);
  p->pace_tokens    = t - over;
  p->pace_refill_ms = now_ms;
#ifdef SRVRUN_PACE_FINE
  p->pace_refill_us = srvrun_pace_now_us();
#endif
}

void srvrun_pace_refill(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_pace_refill_at(&c->pth[c->l.txp], ctx->now_ms);
}

/* The tokens a DATAGRAM of len payload bytes waits for: its whole packet and,
 * when a DATAGRAM was also the last thing c sent, as much again toward the
 * streams' debt (srvrun_pace_charge_dg pays it). A DATAGRAM backlog thus
 * leaves the debt half the rate, while one between two slices, as voice
 * beside a stream mostly is, waits for itself only. */
static u64 srvrun_dg_need(const srvrun_pth* p, usz len) {
  u64 pkt = len + SRVRUN_DG_PKT_OVERHEAD;
  return pkt + (p->pace_dg_last ? u64_min(p->pace_debt, pkt) : 0);
}

/* c's window has no room for a DATAGRAM of len payload bytes, or its bucket
 * holds less than srvrun_dg_need. */
static int srvrun_dg_must_wait(const srvrun_conn* c, usz len) {
  const srvrun_pth* p = &c->pth[c->l.txp];
  return srvrun_dg_cwnd_blocked(c, c->l.txp, len) ||
         (p->srtt_ms && p->pace_tokens < srvrun_dg_need(p, len));
}

/* RFC 9221 5.4 / RFC 9002 7.7: refills c's pacer to now_ms (side effect),
 * then 1 while a ring DATAGRAM of len payload bytes must wait -- c's window
 * has no room, or the bucket holds less than srvrun_dg_need (the packet
 * with SRVRUN_DG_PKT_OVERHEAD, since that is the charge: a payload-only gate
 * let small datagrams overspend the rate). Unlike the
 * stream pump's gate (srvrun_pace_ok) there is no overdraft. It does not
 * wait for all of the streams' debt (pace_debt), which would hold voice
 * behind up to a full pass of stream data. Unpaced until the first RTT
 * sample. A held datagram means c is not application limited (RFC 9002
 * 7.8). */
int srvrun_dg_refill_held(srvrun_conn* c, usz len, u64 now_ms) {
  srvrun_pth* p = &c->pth[c->l.txp];
  srvrun_pace_refill_at(p, now_ms);
  if (!srvrun_dg_must_wait(c, len)) {
    return 0;
  }
  cc_note_limited(&p->cc, 0, now_ms);
  return 1;
}

/* Spend bytes from the bucket; what it does not hold becomes debt, which
 * srvrun_pace_ok makes the stream pump wait out, up to
 * SRVRUN_PACE_DEBT_MAX. Nothing is owed for unpaced sends. */
static void srvrun_pace_spend(srvrun_pth* p, usz bytes) {
  u64 paid = u64_min(p->pace_tokens, bytes);
  if (!p->srtt_ms) {
    return;
  }
  p->pace_tokens -= paid;
  p->pace_debt = u64_min(p->pace_debt + bytes - paid, SRVRUN_PACE_DEBT_MAX);
}

/* Charge a sent slice: the streams had their turn, the DATAGRAMs may go. */
void srvrun_pace_charge(srvrun_conn* c, usz bytes) {
  srvrun_pth* p   = &c->pth[c->l.txp];
  p->pace_dg_last = 0;
  srvrun_stream_served(c);
  srvrun_pace_spend(p, bytes);
}

/* Charge a sent DATAGRAM, then let up to as many tokens again pay off the
 * streams' debt: tokens - debt stays as charged, but a DATAGRAM backlog
 * cannot keep the bucket below the debt, and the streams silent, forever
 * (srvrun_dg_need holds the next one until those tokens are there). */
void srvrun_pace_charge_dg(srvrun_conn* c, usz bytes) {
  srvrun_pth* p = &c->pth[c->l.txp];
  u64         repay;
  srvrun_pace_spend(p, bytes);
  repay = u64_min(u64_min(p->pace_debt, p->pace_tokens), bytes);
  p->pace_debt -= repay;
  p->pace_tokens -= repay;
  p->pace_dg_last = 1;
}

/* 1 when pacing allows a send now: unpaced until the first RTT sample; in
 * the sub-poll-tick regime (srvrun_pace_within_poll_tick) the token bucket
 * decides -- every pass credits the time since the last one, so throughput
 * follows the pacing rate and not how often the loop wakes, while a burst
 * stays under the bucket and cannot overflow a shallow bottleneck queue;
 * past one poll tick, the absolute next_send_ms deadline. */
int srvrun_pace_ok(const srvrun_step_ctx* ctx, const srvrun_conn* c) {
  const srvrun_pth* p = &c->pth[c->l.txp];
  if (!p->srtt_ms) {
    return 1;
  }
  if (srvrun_pace_within_poll_tick(p)) {
    return p->pace_tokens > p->pace_debt;
  }
  return ctx->now_ms >= p->next_send_ms;
}

/* The ms at which p's bucket, refilled at the pacing rate, holds need
 * bytes. Callers guarantee srtt_ms != 0. */
static u64 srvrun_pace_tokens_at_ms(const srvrun_pth* p, u64 need) {
  u64 rate = srvrun_pace_rate(p);
  if (p->pace_tokens >= need) {
    return p->pace_refill_ms;
  }
  return p->pace_refill_ms + (need - p->pace_tokens + rate - 1) / rate;
}

/* The first ms srvrun_pace_ok holds. */
u64 srvrun_pace_stream_at_ms(const srvrun_conn* c, int slot) {
  const srvrun_pth* p = &c->pth[slot];
  if (!p->srtt_ms) {
    return 0;
  }
  return srvrun_pace_within_poll_tick(p)
             ? srvrun_pace_tokens_at_ms(p, p->pace_debt + 1)
             : p->next_send_ms;
}

u64 srvrun_pace_dg_at_ms(const srvrun_conn* c, int slot, usz len) {
  const srvrun_pth* p = &c->pth[slot];
  if (!p->srtt_ms || srvrun_dg_cwnd_blocked(c, slot, len)) {
    return 0;
  }
  return srvrun_pace_tokens_at_ms(p, srvrun_dg_need(p, len));
}

/* 1 if the token bucket paces p rather than next_send_ms: BBR always
 * (pacing at pacing_gain x btl_bw is its core mechanism,
 * srvrun_pace_rate_raw), NewReno and CUBIC while the pacing interval is
 * under SRVRUN_PTO_MS. RFC 9002 7.7 intends smoothing bursts, not capping
 * throughput: next_send_ms admits one pass per interval, so at short
 * intervals the send rate would follow how often the loop wakes, while the
 * bucket credits all the time that passed in between. */
int srvrun_pace_within_poll_tick(const srvrun_pth* p) {
  return p->cc.algo == CC_ALGO_BBR ||
         pacing_interval(p->srtt_ms, p->cc.cwnd, MAX_DATAGRAM) < SRVRUN_PTO_MS;
}

/* Schedule the next paced send (RFC 9002 7.7: ~1.25x cwnd/srtt rate) --
 * a no-op (send stays due now) while the real interval already fits inside
 * one poll tick, see srvrun_pace_within_poll_tick. The wait is one packet's
 * interval however many slices the pass sent: a pass over 20 ready streams
 * is a burst of 20 packets for the price of one, and only the congestion
 * window bounds it -- 38 bytes per ms of RTT at most at such an interval,
 * under 20 packets up to an RTT of 600 ms. Debt is dropped: kept, it would
 * be paid in one long pause once the rate rises into the bucket's range. */
void srvrun_pace_next(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_pth* p = &c->pth[c->l.txp];
  if (srvrun_pace_within_poll_tick(p)) {
    return;
  }
  p->pace_debt = 0;
  p->next_send_ms =
      ctx->now_ms + cc_pacing_ms(&p->cc, p->srtt_ms, MAX_DATAGRAM);
}
