#include "app/webrtc/peer/rtcpeer_impl.h"

/* What a compound RTCP packet to the browser says: one SR for each section
 * that sent since the last ones, else an RR; the blocks about the browser's
 * streams are in the first. */

/* ---- what the browser sent ---- */

static void rtcpeer_rep_blocks(rtcpeer_rep* c) {
  rtcpeer* p = c->p;
  for (usz i = 0; i < RTCPEER_IN; i++) {
    c->rb_n += rtcpeer_is_member(&p->g.rx[i]) &&
               rtprx_report(&p->g.rx[i].rtp, p->r->now_ms, &c->rb[c->rb_n]);
  }
}

/* ---- what it was sent ---- */

static void rtcpeer_rep_sr(rtcpeer_rep* c, usz i) {
  rtcpeer* p   = c->p;
  u64      ntp = rtcp_ntp(p->r->cfg.epoch_ms + p->r->now_ms);
  rtcp_sr  sr;
  if (rtcpeer_sends(&p->g.line[i]) &&
      rtptx_sr(&p->g.tx[i].rtp, p->r->now_ms, ntp, &sr)) {
    rtcpeer_cc_unsent(p, i, &sr);
    (void)rtcp_put_sr(&c->o, &sr, c->rb, c->rb_n);
    c->rb_n = 0;
    c->srs |= 1u << i;
    c->sr_n++;
  }
}

/* Each section gets its turn first; sr_at moves past the last one looked
 * at. */
static void rtcpeer_rep_srs(rtcpeer_rep* c) {
  rtcpeer* p  = c->p;
  usz      n  = p->g.line_n;
  usz      at = p->g.sr_at;
  while (n && c->sr_n < RTCPEER_SRS) {
    rtcpeer_rep_sr(c, at);
    at = (at + 1) % p->g.line_n;
    n--;
  }
  p->g.sr_at = (u8)at;
}

static void rtcpeer_rep_rr(rtcpeer_rep* c) {
  if (!c->sr_n) {
    (void)rtcp_put_rr(&c->o, c->p->g.rr_ssrc, c->rb, c->rb_n);
  }
}

/* ---- names ---- */

static wired_span rtcpeer_cname(const rtcpeer* p) {
  return wired_span_of(p->g.names, RTCPEER_CNAME);
}

static void rtcpeer_rep_name(rtcpeer_rep* c, usz i) {
  const rtcpeer_line* l = &c->p->g.line[i];
  if (c->srs >> i & 1) {
    (void)rtcp_put_sdes(
        &c->o, c->p->g.tx[i].rtp.ssrc, rtcpeer_cname(c->p),
        wired_span_of(l->mid, l->mid_n));
  }
}

/* RFC 3550 6.1: every compound has the CNAME of its first source. */
static void rtcpeer_rep_names(rtcpeer_rep* c) {
  for (usz i = 0; i < c->p->g.line_n; i++) {
    rtcpeer_rep_name(c, i);
  }
  if (!c->sr_n) {
    (void)rtcp_put_sdes(
        &c->o, c->p->g.rr_ssrc, rtcpeer_cname(c->p), wired_span_of(0, 0));
  }
}

/* ---- packets ---- */

void rtcpeer_rep_regular(rtcpeer_rep* c) {
  rtcpeer_rep_blocks(c);
  rtcpeer_rep_srs(c);
  rtcpeer_rep_rr(c);
  rtcpeer_rep_names(c);
  rtcpeer_fb_put(c->p, &c->o);
  rtcpeer_cc_fb_put(c->p, &c->o);
}

/* RFC 4585 3.1, RFC 5506 3.4.2: feedback between two reports, alone when
 * that is agreed. */
void rtcpeer_rep_feedback(rtcpeer_rep* c) {
  if (!c->p->g.rsize) {
    (void)rtcp_put_rr(&c->o, c->p->g.rr_ssrc, 0, 0);
    rtcpeer_rep_names(c);
  }
  rtcpeer_fb_put(c->p, &c->o);
  rtcpeer_cc_fb_put(c->p, &c->o);
}

/* ---- BYE ---- */

static usz rtcpeer_bye_list(const rtcpeer* p, u32* ssrc) {
  usz n     = 0;
  ssrc[n++] = p->g.rr_ssrc;
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_sends(&p->g.line[i])) {
      ssrc[n++] = p->g.tx[i].rtp.ssrc;
    }
  }
  return n;
}

static void rtcpeer_rep_leave(rtcpeer_rep* c, const u32* ssrc, usz n) {
  (void)rtcp_put_rr(&c->o, c->p->g.rr_ssrc, 0, 0);
  rtcpeer_rep_names(c);
  (void)rtcp_put_bye(&c->o, ssrc, n);
}

void rtcpeer_rep_bye(rtcpeer_rep* c) {
  u32 ssrc[1 + RTCSDP_MEDIA_MAX];
  rtcpeer_rep_leave(c, ssrc, rtcpeer_bye_list(c->p, ssrc));
}

void rtcpeer_rep_left(rtcpeer_rep* c) { rtcpeer_rep_leave(c, &c->left, 1); }
