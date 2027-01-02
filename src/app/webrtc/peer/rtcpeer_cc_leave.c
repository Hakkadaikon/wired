#include "app/webrtc/peer/rtcpeer_impl.h"

/* A packet leaves: who has to know. */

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

/* The last number of m goes to no packet: an SR does not count it, and a loss
 * there is none of the path. */
static void rtcpeer_cc_void(rtcpeer* p, usz m, usz pay) {
  rtptx* x = &p->g.tx[m].rtp;
  x->packets--;
  x->octets -= (u32)pay;
  rtcpeer_cc_skipped(p, m);
}

/* It is protected here, and not before: see rtcpeer_cc_forget. */
int rtcpeer_cc_seal(rtcpeer* p, usz m, u16 seq, wired_obuf* o, usz pay) {
  int ok = rtcpeer_seal(p, o);
  if (ok) {
    rtcpeer_cc_leave(p, m, seq, wired_span_of(o->p, o->len));
  } else {
    rtcpeer_cc_void(p, m, pay);
  }
  return ok;
}

void rtcpeer_cc_again(rtcpeer* p, usz m, u16 seq, wired_span pkt) {
  p->cc.tx[m].resent++;
  rtcpeer_cc_tally(p, m)->resent++;
  rtcpeer_cc_leave(p, m, seq, pkt);
}

void rtcpeer_cc_skipped(rtcpeer* p, usz m) { p->cc.tx[m].skipped++; }
