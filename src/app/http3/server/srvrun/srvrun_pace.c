#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_dg_must_wait(const srvrun_conn* c, usz len);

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

/* RFC 9221 5.4 / RFC 9002 7.7: refills c's pacer to now_us (side effect),
 * then 1 while a ring DATAGRAM of len payload bytes must wait -- c's window
 * has no room, or the bucket holds less than srvrun_dg_need (the packet
 * with SRVRUN_DG_PKT_OVERHEAD, since that is the charge: a payload-only gate
 * let small datagrams overspend the rate). Unlike the
 * stream pump's gate (srvrun_pace_ok) there is no overdraft. It does not
 * wait for all of the streams' debt (pace_debt), which would hold voice
 * behind up to a full pass of stream data. Unpaced until the first RTT
 * sample. A held datagram means c is not application limited (RFC 9002
 * 7.8). */
int srvrun_dg_refill_held(srvrun_conn* c, usz len, u64 now_us) {
  srvrun_pth* p = &c->pth[c->l.txp];
  srvrun_pace_refill_at(p, now_us);
  if (!srvrun_dg_must_wait(c, len)) {
    return 0;
  }
  cc_note_limited(&p->cc, 0, now_us / 1000);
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

/* The first us srvrun_pace_ok holds. */
u64 srvrun_pace_stream_at_us(const srvrun_conn* c, int slot) {
  const srvrun_pth* p = &c->pth[slot];
  if (!p->srtt_ms) {
    return 0;
  }
  return srvrun_pace_within_poll_tick(p)
             ? srvrun_pace_tokens_at_us(p, p->pace_debt + 1)
             : p->next_send_ms * 1000;
}

u64 srvrun_pace_dg_at_us(const srvrun_conn* c, int slot, usz len) {
  const srvrun_pth* p = &c->pth[slot];
  if (!p->srtt_ms || srvrun_dg_cwnd_blocked(c, slot, len)) {
    return 0;
  }
  return srvrun_pace_tokens_at_us(p, srvrun_dg_need(p, len));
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
