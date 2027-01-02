#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Congestion control feedback (RFC 8888 3.1), packet by packet. */

/* ---- one packet ---- */

void rtcpeer_cc_arrived(rtcpeer* p, rcsent_ent* e, const rtcpeer_cc_when* w) {
  rcnada* n   = &p->cc.rate.nada;
  u64     was = rcsent_when(e, p->r->now_ms);
  e->state    = RCSENT_GOT;
  if (w->known & !e->again) {
    rcnada_packet(n, p->r->now_ms, (i64)(was * 1024 / 1000), w->at, e->len);
  } else {
    rcnada_again(n, e->len);
  }
}

void rtcpeer_cc_missed(rcsent_ent* e) {
  if (e->state == RCSENT_AWAY) {
    e->state = RCSENT_MISSED;
  }
}

/* What was never sent, and what was reported before, says nothing (RFC 8888
 * 3.1). */
rcsent_ent* rtcpeer_cc_open(rcsent* log, u16 seq) {
  rcsent_ent* e = rcsent_get(log, seq);
  return e && e->state < RCSENT_LOST ? e : 0;
}

/* ---- RFC 8888 ---- */

typedef struct {
  rtcpeer* p;
  rcsent*  log;
  u64      at;   /* the report's time, 1/1024 s on the browser's clock */
  u64      sent; /* when the newest packet in it left, 0 = none */
  u16      ato;  /* and how long before the report it came */
} rtcpeer_cc_rep;

/* Two values of ato say that there is no time. */
static void rtcpeer_cc_here(
    rtcpeer_cc_rep* c, rcsent_ent* e, const rtcp_cc_metric* k) {
  rtcpeer_cc_when w = {k->ato < 0x1ffe, (i64)(c->at - k->ato)};
  if (w.known & !e->again) {
    c->sent = rcsent_when(e, c->p->r->now_ms);
    c->ato  = k->ato;
  }
  rtcpeer_cc_arrived(c->p, e, &w);
}

static void rtcpeer_cc_metric(
    rtcpeer_cc_rep* c, rcsent_ent* e, const rtcp_cc_metric* k) {
  if (k->received) {
    rtcpeer_cc_here(c, e, k);
  } else {
    rtcpeer_cc_missed(e);
  }
}

static void rtcpeer_cc_block(rtcpeer_cc_rep* c, const rtcp_cc_block* b) {
  rtcp_cc_metric k;
  for (usz i = 0; rtcp_cc_get(b, i, &k); i++) {
    rcsent_ent* e = rtcpeer_cc_open(c->log, (u16)(b->begin + i));
    if (e) {
      rtcpeer_cc_metric(c, e, &k);
    }
  }
}

static int rtcpeer_cc_block_next(
    rtcpeer* p, const rtcp_pkt* k, usz* off, rtcp_cc_block* b) {
  return rtcp_cc_next(k, off, b) && rtcpeer_cc_may_report(p, b->metrics.n / 2);
}

static void rtcpeer_cc_blocks(rtcpeer_cc_rep* c, const rtcp_pkt* k) {
  rtcp_cc_block b;
  usz           off = 0;
  while (rtcpeer_cc_block_next(c->p, k, &off, &b)) {
    usz m = rtcpeer_tx_of(c->p, b.ssrc);
    if (m < c->p->g.line_n) {
      c->log = &c->p->cc.tx[m].log;
      rtcpeer_cc_block(c, &b);
    }
  }
}

/* The 32 bits of the time go round in 18 hours. */
static u64 rtcpeer_cc_rts(rtcpeer* p, u32 rts) {
  i32 d = p->cc.rts_known ? (i32)(rts - p->cc.rts) : 0;
  if (!p->cc.rts_known) {
    p->cc.rts_ext = (1ull << 32) + rts;
  }
  p->cc.rts_known = 1;
  p->cc.rts       = rts;
  p->cc.rts_ext += (u64)(i64)d;
  return p->cc.rts_ext >> 6;
}

static void rtcpeer_cc_trip(rtcpeer_cc_rep* c) {
  u64 took = c->p->r->now_ms - c->sent, held = (u64)c->ato * 1000 / 1024;
  if (c->sent) {
    rcrate_rtt(&c->p->cc.rate, (u32)(took - u64_min(held, took)));
  }
}

static void rtcpeer_cc_ccfb(rtcpeer* p, const rtcp_pkt* k, u32 rts) {
  rtcpeer_cc_rep c = {.p = p, .at = rtcpeer_cc_rts(p, rts)};
  rtcpeer_cc_blocks(&c, k);
  rtcpeer_cc_trip(&c);
  rtcpeer_cc_reported(p);
}

void rtcpeer_cc_on_ccfb(rtcpeer* p, const rtcp_pkt* k) {
  u32 rts;
  if (rtcp_cc_time(k, &rts) && rtcpeer_cc_agreed(p, RTCSDP_FB_CCFB)) {
    rtcpeer_cc_ccfb(p, k, rts);
  }
}
