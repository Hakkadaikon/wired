#include "app/http3/server/srvrun/srvrun_impl.h"

static u64  srvrun_pace_rate_raw(const srvrun_conn* c);
static u64  srvrun_pace_rate(const srvrun_conn* c);
static u64  srvrun_pace_new_tokens(const srvrun_conn* c, u64 now_ms);
static int  srvrun_hystart_paces(const srvrun_conn* c);
static void srvrun_pace_refill_at(srvrun_conn* c, u64 now_ms);

/* Bytes per ms the pacer refills at: BBR paces at its own model's
 * pacing_gain% x btl_bw (falling back to the generic formula until the
 * first bandwidth sample); Reno/Cubic at RFC 9002 7.7's 1.25 * cwnd /
 * srtt. Callers guarantee srtt_ms != 0. */
static u64 srvrun_pace_rate_raw(const srvrun_conn* c) {
  if (c->cc.algo == CC_ALGO_BBR && c->cc.bbr.btl_bw) {
    return bbr_pacing_gain_pct(&c->cc.bbr) * c->cc.bbr.btl_bw / 100;
  }
  return 5 * c->cc.cwnd / (4 * c->srtt_ms);
}

/* Floored at 1 B/ms so a degenerate estimate can never stall the refill
 * entirely (the tokens would otherwise never accumulate again). */
static u64 srvrun_pace_rate(const srvrun_conn* c) {
  return u64_max(srvrun_pace_rate_raw(c), 1);
}

/* The uncapped balance after refilling for the wall time since the last
 * refill. pace_refill_ms == 0 means "never refilled": a full bucket, so the
 * very first paced pass is not stalled (real monotonic now_ms is never 0 --
 * only a fresh connection carries the 0 stamp). */
static u64 srvrun_pace_new_tokens(const srvrun_conn* c, u64 now_ms) {
  if (!c->pace_refill_ms) {
    return SRVRUN_PACE_BURST;
  }
  return c->pace_tokens + (now_ms - c->pace_refill_ms) * srvrun_pace_rate(c);
}

/* Advance the token bucket by the wall time since the last refill, capped
 * at the burst ceiling; what does not fit pays off the debt. Run by every pump
 * pass (srvrun_pump_sess) and every ring-datagram check (srvrun_dg_refill_held)
 * -- repeated calls at one now_ms add nothing, so a frozen-time pass never
 * sends past one bucket. */
static void srvrun_pace_refill_at(srvrun_conn* c, u64 now_ms) {
  u64 t, over;
  if (!c->srtt_ms) {
    return; /* unpaced until the first RTT sample */
  }
  t    = srvrun_pace_new_tokens(c, now_ms);
  over = u64_max(t, SRVRUN_PACE_BURST) - SRVRUN_PACE_BURST;
  c->pace_debt -= u64_min(c->pace_debt, over);
  c->pace_tokens    = t - over;
  c->pace_refill_ms = now_ms;
}

void srvrun_pace_refill(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_pace_refill_at(c, ctx->now_ms);
}

/* RFC 9221 5.4 / RFC 9002 7.7: refills c's pacer to now_ms (side effect),
 * then 1 while a ring DATAGRAM of len payload bytes must wait -- c's window
 * has no room, or the bucket holds less than the whole packet (len plus
 * SRVRUN_DG_PKT_OVERHEAD; the charge is the sealed packet, so a payload-only
 * gate let small datagrams overspend the rate). Unlike the stream pump's
 * gate (srvrun_pace_ok) there is no overdraft. It does not wait for the
 * streams' debt (pace_debt), which would hold voice behind up to a bucket of
 * stream data; srvrun_pace_charge_dg keeps that from starving the streams.
 * Unpaced until the first RTT sample. */
int srvrun_dg_refill_held(srvrun_conn* c, usz len, u64 now_ms) {
  srvrun_pace_refill_at(c, now_ms);
  return srvrun_dg_cwnd_blocked(c, len) ||
         (c->srtt_ms && c->pace_tokens < len + SRVRUN_DG_PKT_OVERHEAD);
}

/* Spend bytes from the bucket; what it does not hold becomes debt, which
 * srvrun_pace_ok makes the stream pump wait out. Capped at one bucket so a
 * burst of probes, which skip the pacer (RFC 9002 7.5), cannot silence the
 * streams for long. Nothing is owed for unpaced sends. */
void srvrun_pace_charge(srvrun_conn* c, usz bytes) {
  u64 paid = u64_min(c->pace_tokens, bytes);
  if (!c->srtt_ms) {
    return;
  }
  c->pace_tokens -= paid;
  c->pace_debt = u64_min(c->pace_debt + bytes - paid, SRVRUN_PACE_BURST);
}

/* Charge a sent DATAGRAM, then let up to as many tokens again pay off the
 * streams' debt: tokens - debt stays as charged, but a DATAGRAM backlog
 * cannot keep the bucket below the debt, and the streams silent, forever. */
void srvrun_pace_charge_dg(srvrun_conn* c, usz bytes) {
  u64 repay;
  srvrun_pace_charge(c, bytes);
  repay = u64_min(u64_min(c->pace_debt, c->pace_tokens), bytes);
  c->pace_debt -= repay;
  c->pace_tokens -= repay;
}

/* 1 when pacing allows a send now: unpaced until the first RTT sample; in
 * the sub-poll-tick regime (srvrun_pace_within_poll_tick) the token bucket
 * decides -- the ACK-clocked steps refill it, so throughput follows the
 * pacing rate instead of the 25ms poll cadence, while a burst stays under
 * the bucket and cannot overflow a shallow bottleneck queue; past one poll
 * tick, the absolute next_send_ms deadline as before. */
int srvrun_pace_ok(const srvrun_step_ctx* ctx, const srvrun_conn* c) {
  if (!c->srtt_ms) {
    return 1;
  }
  if (srvrun_pace_within_poll_tick(c)) {
    return c->pace_tokens > c->pace_debt;
  }
  return ctx->now_ms >= c->next_send_ms;
}

/* The ms at which c's bucket, refilled at the pacing rate, holds need
 * bytes. Callers guarantee srtt_ms != 0. */
static u64 srvrun_pace_tokens_at_ms(const srvrun_conn* c, u64 need) {
  u64 rate = srvrun_pace_rate(c);
  if (c->pace_tokens >= need) {
    return c->pace_refill_ms;
  }
  return c->pace_refill_ms + (need - c->pace_tokens + rate - 1) / rate;
}

/* The first ms srvrun_pace_ok holds. */
u64 srvrun_pace_stream_at_ms(const srvrun_conn* c) {
  if (!c->srtt_ms) {
    return 0;
  }
  return srvrun_pace_within_poll_tick(c)
             ? srvrun_pace_tokens_at_ms(c, c->pace_debt + 1)
             : c->next_send_ms;
}

u64 srvrun_pace_dg_at_ms(const srvrun_conn* c, usz len) {
  if (!c->srtt_ms || srvrun_dg_cwnd_blocked(c, len)) {
    return 0;
  }
  return srvrun_pace_tokens_at_ms(c, len + SRVRUN_DG_PKT_OVERHEAD);
}

/* 1 if the token bucket paces c rather than next_send_ms: BBR always
 * (pacing at pacing_gain x btl_bw is its core mechanism,
 * srvrun_pace_rate_raw), NewReno and CUBIC while the pacing interval is
 * under SRVRUN_PTO_MS. RFC 9002 7.7 intends smoothing bursts, not capping
 * throughput: next_send_ms admits one pass per interval, so at short
 * intervals the send rate would follow how often the loop wakes, while the
 * bucket credits all the time that passed in between. */
int srvrun_pace_within_poll_tick(const srvrun_conn* c) {
  return c->cc.algo == CC_ALGO_BBR ||
         pacing_interval(c->srtt_ms, c->cc.cwnd, MAX_DATAGRAM) < SRVRUN_PTO_MS;
}

/* Schedule the next paced send (RFC 9002 7.7: ~1.25x cwnd/srtt rate) --
 * a no-op (send stays due now) while the real interval already fits inside
 * one poll tick, see srvrun_pace_within_poll_tick. */
void srvrun_pace_next(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (srvrun_pace_within_poll_tick(c)) {
    return;
  }
  c->next_send_ms =
      ctx->now_ms + cc_pacing_ms(&c->cc, c->srtt_ms, MAX_DATAGRAM);
}

/* 1 while HyStart++ governs this connection's growth: the INITIAL
 * Reno/Cubic slow start only (RFC 9406 4.3) -- ssthresh is still its
 * initial infinity, so no loss and no HyStart++ exit has happened yet. BBR's
 * ack bytes feed its own model, never slow-start growth. */
static int srvrun_hystart_paces(const srvrun_conn* c) {
  return c->cc.algo != CC_ALGO_BBR && c->cc.ssthresh == ~(u64)0;
}

/* The bytes to credit cc_on_ack with: HyStart++'s CSS growth divisor
 * (hystart_acked) while Reno/Cubic are still in slow start. */
u64 srvrun_css_acked(const srvrun_conn* c, u64 bytes) {
  return srvrun_hystart_paces(c) ? hystart_acked(&c->hs, bytes) : bytes;
}

/* Feed the step's one RTT sample (srvrun_ackstep_rtt, RFC 9406 4.2) to
 * the slow-start exit detector; on the verdict, end slow start by dropping
 * ssthresh to the current window. Round boundary: the next pn to be sent.
 * Does NOT touch the RTT estimator, which takes its own sample per step
 * from the largest acknowledged (RFC 9002 5.1, srvrun_rec_on_acks). */
void srvrun_hystart_ack(srvrun_conn* c, u64 pn, u64 sent_ms, u64 now) {
  if (!srvrun_hystart_paces(c)) {
    return;
  }
  if (hystart_sample(&c->hs, now - sent_ms, pn, c->l.tx_pn)) {
    c->cc.ssthresh = c->cc.cwnd;
  }
}

/* How many of sess's own in-flight log entries [lo, hi] covers, regardless
 * of byte length -- wired_sendsess_peek_ack's own bytes==0 return (a
 * bare-FIN round's synthetic 0-byte slice, srvrun_pump_wt_fin_ only) must
 * not be mistaken for "nothing of ours was hit" the way it legitimately is
 * for a resp[]/wtsend slot with no in-flight data at all: a 0-byte slice
 * still needs its own wired_sendsess_ack, or its log entry never clears
 * and the slot never reaps (wired_sendsess_done keeps seeing it as pending
 * forever). The count also feeds the PMTU big-ACK check
 * (srvrun_pmtu_note_ack). */
u64 srvrun_range_hits(const wired_sendsess* sess, u64 lo, u64 hi) {
  u64 n = 0;
  for (usz i = 0; i < sess->log_hi; i++) {
    n += (u64)wired_sendsess_covered(&sess->log[i], lo, hi);
  }
  return n;
}
