#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What the browser's receiver reports say about the path. */

/* An interval is closed by the first report after this time and a round
 * trip. */
#define RTCPEER_CC_IV_MS 500
/* ---- report blocks ---- */

static u32 rtcpeer_cc_u32(i64 v, u32 most) {
  return v < 0 ? 0 : (u32)u64_min((u64)v, most);
}

/* Numbers the browser should have seen since its last block. The first one
 * counts from the start. */
static u32 rtcpeer_cc_expected(const rtcpeer_cc_tx* t, const rtcp_rb* rb) {
  i64 d = (i32)(rb->max_seq - t->max_seq);
  return t->reported ? rtcpeer_cc_u32(d, 0xffff) : t->sent + t->skipped;
}

/* Losses not counted so far. The browser takes a packet that is sent again
 * for one that came after all, and a number left out for a loss. The sum runs
 * from the start, so that one resent before and received after a report
 * counts once. */
static u32 rtcpeer_cc_lost(rtcpeer_cc_tx* t, const rtcp_rb* rb, u32 expected) {
  i64 all = (i64)rb->lost + t->resent - t->skipped;
  i64 d   = all - t->lost;
  t->lost = d > 0 ? all : t->lost;
  return rtcpeer_cc_u32(d, expected);
}

static void rtcpeer_cc_note(rtcpeer* p, usz m, const rtcp_rb* rb) {
  rtcpeer_cc_tx*  t        = &p->cc.tx[m];
  rtcpeer_cc_sum* s        = &p->cc.sum[rtcpeer_cc_kind(p, m)];
  u32             expected = rtcpeer_cc_expected(t, rb);
  u32             lost     = rtcpeer_cc_lost(t, rb, expected);
  rtcpeer_cc_tally(p, m)->lost += lost;
  s->lost += lost;
  s->expected += expected;
  t->reported = 1;
  t->max_seq  = rb->max_seq;
}

void rtcpeer_cc_on_rb(rtcpeer* p, usz m, const rtcp_rb* rb, int timed) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  if (timed) {
    rcrate_rtt(&p->cc.rate, p->g.tx[m].rtp.rtt_ms);
  }
  rtcpeer_cc_note(p, m, rb);
  rtcpeer_cc_media(p, m, rb->max_seq);
  t->sent = 0;
}

/* ---- intervals ---- */

static u32 rtcpeer_cc_rate(u64 octets, u32 ms) {
  return (u32)u64_min(octets * 8000 / u64_max(ms, 1), 0xffffffff);
}

/* The rate held something back, or nearly did. */
static u8 rtcpeer_cc_tight(const rtcpeer* p, u32 bps) {
  return (u8)(p->cc.tight | ((u64)bps * 4 >= (u64)rcrate_bps(&p->cc.rate) * 3));
}

static void rtcpeer_cc_use(rtcpeer* p, u32 ms) {
  const rtcpeer_cc_sum *a = &p->cc.sum[0], *v = &p->cc.sum[1];
  u32                   packets = a->packets + v->packets;
  u32                   octets  = a->octets + v->octets;
  u32                   bps     = rtcpeer_cc_rate(octets, ms);
  rctfrc_in             in      = {
      .iv      = {a->expected + v->expected, a->lost + v->lost, 0},
      .ms      = ms,
      .size    = octets / (u32)u64_max(packets, 1),
      .bps     = bps,
      .limited = rtcpeer_cc_tight(p, bps)};
  if (packets) {
    rcrate_interval(&p->cc.rate, &in);
  }
  p->cc.arrived_bps = (u32)((u64)bps * (in.iv.expected - in.iv.lost) /
                            u64_max(in.iv.expected, 1));
}

static void rtcpeer_cc_close(rtcpeer* p, u32 ms) {
  rtcpeer_cc_use(p, ms);
  rtcpeer_cc_congested(p, RTCPEER_CC_AUDIO, ms);
  rtcpeer_cc_congested(p, RTCPEER_CC_VIDEO, ms);
  /* Of the two only video follows the rate. */
  rcrate_most(&p->cc.rate, p->cc.brk[RTCPEER_CC_VIDEO].most_bps);
  bytes_memset(p->cc.sum, 0, sizeof p->cc.sum);
  p->cc.tight = 0;
  p->cc.iv_ms = p->r->now_ms;
}

/* An interval nothing was reported on goes on. */
void rtcpeer_cc_on_report(rtcpeer* p) {
  u64 ms = p->r->now_ms - p->cc.iv_ms;
  if (p->cc.sum[0].expected + p->cc.sum[1].expected &&
      ms >= u64_max(RTCPEER_CC_IV_MS, p->cc.rate.rtt_ms)) {
    rtcpeer_cc_close(p, (u32)u64_min(ms, 60000));
  }
}
