#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Packets on their way out. Audio goes at once. Video waits in the memory
 * for NACKs until the rate has room for it: a key frame is many times the
 * size of the others and would fill the queue of the path (RFC 5104 5). */

/* ---- one packet ---- */

/* An interval begins with the first packet in it: a pause is not a time in
 * which little was sent. */
static void rtcpeer_cc_iv_open(rtcpeer* p) {
  if (!(p->cc.sum[RTCPEER_CC_AUDIO].packets |
        p->cc.sum[RTCPEER_CC_VIDEO].packets)) {
    p->cc.iv_ms = p->r->now_ms;
  }
}

/* RFC 8888 3: the time is taken where the packet leaves. */
static void rtcpeer_cc_leave(rtcpeer* p, usz m, u16 seq, wired_span pkt) {
  rtcpeer_cc_sum* s = &p->cc.sum[rtcpeer_cc_kind(p, m)];
  usz             n = pkt.n + RTCPTM_IP_UDP; /* what the path carries */
  rtcpeer_cc_iv_open(p);
  s->packets++;
  s->octets += (u32)n;
  p->cc.tx[m].sent++;
  rtcpeer_cc_pay(p, n);
  rtcpeer_cc_expect(p, m, (u32)n);
  rcbreak_sent(&p->cc.brk[rtcpeer_cc_kind(p, m)], p->r->now_ms);
  rcsent_put(&p->cc.tx[m].log, p->r->now_ms, seq, n);
  rtcpeer_cc_tcc_sent(p, m, pkt);
  rtcpeer_emit(p, rtcpeer_q_of(p, m), pkt);
}

void rtcpeer_cc_again(rtcpeer* p, usz m, u16 seq, wired_span pkt) {
  p->cc.tx[m].resent++;
  rtcpeer_cc_tally(p, m)->resent++;
  rtcpeer_cc_leave(p, m, seq, pkt);
}

void rtcpeer_cc_skipped(rtcpeer* p, usz m) { p->cc.tx[m].skipped++; }

/* ---- waiting ---- */

static void rtcpeer_cc_hold(
    rtcpeer* p, usz m, u16 seq, wired_span pkt, usz pay) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  if (!rtptx_hist_hold(&p->g.tx[m].hist, seq, pkt, pay)) {
    return;
  }
  t->next = t->q_n ? t->next : seq;
  t->q_n++;
  t->q_oct += (u32)pkt.n;
  t->q_pay += (u32)pay;
}

/* The first one of section m. Numbers that were left out, or lost with the
 * memory in a re-offer, are passed over. */
static const rtptx_slot* rtcpeer_cc_find(rtcpeer* p, usz m) {
  rtcpeer_cc_tx*    t = &p->cc.tx[m];
  rtptx_hist*       h = &p->g.tx[m].hist;
  const rtptx_slot* s = 0;
  while (!s && t->next != p->g.tx[m].rtp.seq) {
    s = rtptx_hist_first(h, p->r->now_ms, t->next++);
  }
  return s;
}

static void rtcpeer_cc_first(rtcpeer* p, usz m) {
  rtcpeer_cc_tx*    t = &p->cc.tx[m];
  const rtptx_slot* s = p->g.tx[m].hist.n ? rtcpeer_cc_find(p, m) : 0;
  if (s) {
    t->q_n--;
    t->q_oct -= s->len;
    t->q_pay -= s->pay;
    rtcpeer_cc_leave(p, m, s->seq, wired_span_of(s->data, s->len));
  } else {
    t->q_n   = 0;
    t->q_oct = t->q_pay = 0;
  }
}

/* The next section with a packet, line_n = none. Each gets its turn. */
static usz rtcpeer_cc_turn(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    usz m = (p->cc.turn + i) % p->g.line_n;
    if (p->cc.tx[m].q_n) {
      p->cc.turn = (u8)(m + 1);
      return m;
    }
  }
  return p->g.line_n;
}

void rtcpeer_cc_drain(rtcpeer* p) {
  usz m;
  rtcpeer_cc_take(p);
  rtcpeer_cc_fill(p);
  while (p->cc.tokens > 0 && (m = rtcpeer_cc_turn(p)) < p->g.line_n) {
    rtcpeer_cc_first(p, m);
  }
}

u32 rtcpeer_cc_wait(const rtcpeer* p) {
  u64 octets = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    octets += p->cc.tx[i].q_oct;
  }
  return (u32)(octets * 8000 / u64_max(rtcpeer_cc_bps(p), 1));
}

/* Without memory for it there is no queue: rtcpeer_cc_admit looks at the
 * debt. */
void rtcpeer_cc_out(rtcpeer* p, usz m, u16 seq, wired_span pkt, usz pay) {
  rtcpeer_cc_fill(p);
  if (p->g.tx[m].hist.n) {
    rtcpeer_cc_hold(p, m, seq, pkt, pay);
    rtcpeer_cc_drain(p);
  } else {
    rtcpeer_cc_leave(p, m, seq, pkt);
  }
}

void rtcpeer_cc_unsent(const rtcpeer* p, usz m, rtcp_sr* sr) {
  sr->packets -= p->cc.tx[m].q_n;
  sr->octets -= p->cc.tx[m].q_pay;
}
