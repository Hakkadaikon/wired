#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Packets on their way out. Audio goes at once. Video waits in the memory
 * for NACKs until the rate has room for it: a key frame is many times the
 * size of the others and would fill the queue of the path (RFC 5104 5). */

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
static rtptx_slot* rtcpeer_cc_find(rtcpeer* p, usz m) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  rtptx_hist*    h = &p->g.tx[m].hist;
  rtptx_slot*    s = 0;
  while (!s && t->next != p->g.tx[m].rtp.seq) {
    s = rtptx_hist_take(h, t->next++);
  }
  return s;
}

/* Protected in its slot; it is kept only if that worked. */
static void rtcpeer_cc_pop(rtcpeer* p, usz m, rtptx_slot* s) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  wired_obuf     o = obuf_of(s->data, sizeof s->data);
  o.len            = s->len;
  t->q_n--;
  t->q_oct -= s->len;
  t->q_pay -= s->pay;
  if (rtcpeer_cc_seal(p, m, s->seq, &o, s->pay)) {
    rtptx_hist_sealed(&p->g.tx[m].hist, s, p->r->now_ms, o.len);
  }
}

static void rtcpeer_cc_first(rtcpeer* p, usz m) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  rtptx_slot*    s = p->g.tx[m].hist.n ? rtcpeer_cc_find(p, m) : 0;
  if (s) {
    rtcpeer_cc_pop(p, m, s);
  } else {
    t->q_n   = 0;
    t->q_oct = t->q_pay = 0;
  }
}

/* "the sender MUST cease transmission" (RFC 8083 4.5), also of what waits. */
static int rtcpeer_cc_waits(const rtcpeer* p, usz m) {
  return p->cc.tx[m].q_n && !rtcpeer_cc_stopped(p, m);
}

/* The next section with a packet, line_n = none. Each gets its turn. */
static usz rtcpeer_cc_turn(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    usz m = (p->cc.turn + i) % p->g.line_n;
    if (rtcpeer_cc_waits(p, m)) {
      p->cc.turn = (u8)(m + 1);
      return m;
    }
  }
  return p->g.line_n;
}

static void rtcpeer_cc_pour(rtcpeer* p) {
  usz m;
  while (p->cc.tokens > 0 && (m = rtcpeer_cc_turn(p)) < p->g.line_n) {
    rtcpeer_cc_first(p, m);
  }
}

void rtcpeer_cc_drain(rtcpeer* p) {
  rtcpeer_cc_take(p);
  rtcpeer_cc_shed(p);
  rtcpeer_cc_fill(p);
  rtcpeer_cc_pour(p);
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
int rtcpeer_cc_out(rtcpeer* p, usz m, u16 seq, wired_obuf* o, usz pay) {
  rtcpeer_cc_fill(p);
  if (!p->g.tx[m].hist.n) {
    return rtcpeer_cc_seal(p, m, seq, o, pay);
  }
  rtcpeer_cc_hold(p, m, seq, wired_span_of(o->p, o->len), pay);
  p->cc.due_ms = p->r->now_ms + rtcpeer_cc_wait(p);
  rtcpeer_cc_pour(p);
  return 1;
}

void rtcpeer_cc_unsent(const rtcpeer* p, usz m, rtcp_sr* sr) {
  sr->packets -= p->cc.tx[m].q_n;
  sr->octets -= p->cc.tx[m].q_pay;
}
