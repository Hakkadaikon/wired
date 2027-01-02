#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/be.h"

/* Reports and feedback from the browser. */

static int rtcpeer_is_ours(const rtcpeer* p, usz i, u32 ssrc) {
  return rtcpeer_sends(&p->g.line[i]) && p->g.tx[i].rtp.ssrc == ssrc;
}

usz rtcpeer_tx_of(const rtcpeer* p, u32 ssrc) {
  usz i = 0;
  while (i < p->g.line_n && !rtcpeer_is_ours(p, i, ssrc)) {
    i++;
  }
  return i;
}

/* ---- reports ---- */

static u64 rtcpeer_ntp(const rtcpeer* p) {
  return rtcp_ntp(p->r->cfg.epoch_ms + p->r->now_ms);
}

static void rtcpeer_on_rb(rtcpeer* p, const rtcp_rb* rb) {
  usz i = rtcpeer_tx_of(p, rb->ssrc);
  int timed;
  if (i == p->g.line_n) {
    return;
  }
  timed = rtptx_on_rb(&p->g.tx[i].rtp, rtcpeer_ntp(p), rb);
  if (timed) {
    p->g.rtt_ms = p->g.tx[i].rtp.rtt_ms;
  }
  p->g.tx[i].named = 1;
  rtcpeer_cc_on_rb(p, i, rb, timed);
}

static void rtcpeer_on_rr(rtcpeer* p, const rtcp_pkt* k) {
  rtcp_rb rb;
  for (usz i = 0; rtcp_get_rb(k, i, &rb); i++) {
    rtcpeer_on_rb(p, &rb);
  }
  rtcpeer_cc_on_report(p);
}

static void rtcpeer_on_sr(rtcpeer* p, const rtcp_pkt* k) {
  rtcp_sr     sr;
  rtcpeer_rx* x = rtcp_get_sr(k, &sr) ? rtcpeer_rx_ssrc(p, sr.ssrc) : 0;
  if (x) {
    rtprx_on_sr(&x->rtp, p->r->now_ms, &sr);
  }
  rtcpeer_on_rr(p, k);
}

/* ---- NACK ---- */

/* No more in RTCPEER_CC_READ_MS than are kept for all sections. */
static int rtcpeer_nack_next(
    rtcpeer* p, const rtcp_fb* fb, u32* pos, u16* seq) {
  return rtcp_nack_next(fb, pos, seq) &&
         rtcpeer_cc_may_read(p, &p->cc.nack_read, 1, RTCPEER_HIST);
}

static void rtcpeer_on_nack(rtcpeer* p, const rtcp_fb* fb) {
  usz m   = rtcpeer_tx_of(p, fb->media);
  u32 pos = 0;
  u16 seq;
  while (m < p->g.line_n && rtcpeer_nack_next(p, fb, &pos, &seq)) {
    rtcpeer_cc_tally(p, m)->nack_in++;
    rtcpeer_again(p, m, seq);
  }
}

/* ---- feedback by format ---- */

typedef struct {
  u8 pt, fmt;
  void (*on)(rtcpeer* p, const rtcp_fb* fb);
} rtcpeer_fbk;

static const rtcpeer_fbk rtcpeer_fbks[3] = {
    {RTCP_PT_RTPFB, RTCP_FMT_NACK, rtcpeer_on_nack},
    {RTCP_PT_PSFB, RTCP_FMT_PLI, rtcpeer_on_pli},
    {RTCP_PT_PSFB, RTCP_FMT_FIR, rtcpeer_on_fir}};

static void rtcpeer_on_fb(rtcpeer* p, const rtcp_pkt* k) {
  rtcp_fb fb;
  for (usz i = 0; i < 3; i++) {
    const rtcpeer_fbk* f = &rtcpeer_fbks[i];
    if (rtcp_get_fb(k, f->pt, f->fmt, &fb)) {
      f->on(p, &fb);
    }
  }
  rtcpeer_cc_on_rtcp(p, k);
}

/* ---- compounds ---- */

/* A BYE ends streams, not the peer: it does not end the consent (RFC 7675
 * 5.2). */
static void rtcpeer_on_bye(rtcpeer* p, const rtcp_pkt* k) {
  u32 ssrc;
  for (usz i = 0; rtcp_get_bye(k, i, &ssrc); i++) {
    rtcpeer_said_bye(p, ssrc);
  }
}

/* RFC 9143 9.2: of SDES only the MID says something that is not known. */
static void rtcpeer_on_sdes(rtcpeer* p, const rtcp_pkt* k) {
  wired_span mid;
  usz        off = 0;
  u32        ssrc;
  while (rtcp_sdes_next(k, &off, RTCP_SDES_MID, &ssrc, &mid)) {
    rtcpeer_named(p, ssrc, mid);
  }
}

/* Passed over, like every unknown type (RFC 3550 6.1). */
static void rtcpeer_on_other(rtcpeer* p, const rtcp_pkt* k) {
  (void)p;
  (void)k;
}

typedef void (*rtcpeer_rtcp_fn)(rtcpeer* p, const rtcp_pkt* k);

static rtcpeer_rtcp_fn rtcpeer_rtcp_by_type(u8 pt) {
  static const rtcpeer_rtcp_fn fn[8] = {[RTCP_PT_SR - 200]    = rtcpeer_on_sr,
                                        [RTCP_PT_RR - 200]    = rtcpeer_on_rr,
                                        [RTCP_PT_SDES - 200]  = rtcpeer_on_sdes,
                                        [RTCP_PT_BYE - 200]   = rtcpeer_on_bye,
                                        [RTCP_PT_RTPFB - 200] = rtcpeer_on_fb,
                                        [RTCP_PT_PSFB - 200]  = rtcpeer_on_fb};
  u8                           i     = (u8)(pt - 200);
  rtcpeer_rtcp_fn              f     = i < 8 ? fn[i] : 0;
  return f ? f : rtcpeer_on_other;
}

/* Every type starts with the SSRC of who sent it (RFC 3550 6.4-6.7, RFC 4585
 * 6.1). */
static void rtcpeer_rtcp_from(rtcpeer* p, const rtcp_pkt* k) {
  if (k->body.n >= 4) {
    rtcpeer_clash(p, be_get_be32(k->body.p));
    rtcpeer_heard_from(p, be_get_be32(k->body.p));
  }
}

/* Firefox agrees on reduced-size packets for video only and then sends them
 * for it; the session is one, so they are taken whatever was agreed. */
void rtcpeer_on_rtcp(rtcpeer* p, wired_span pkt) {
  usz      off = 0;
  rtcp_pkt k;
  if (!rtcp_check(pkt, 1)) {
    return;
  }
  rtcptm_count(&p->g.tm, pkt.n + SRTP_OVERHEAD_MAX);
  rtcpeer_cc_heard(p);
  while (rtcp_next(pkt, &off, &k)) {
    rtcpeer_rtcp_from(p, &k);
    rtcpeer_rtcp_by_type(k.pt)(p, &k);
  }
  rtcpeer_key_tick(p);
}
