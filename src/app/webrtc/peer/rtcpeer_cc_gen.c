#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What the browser is told for its own rate control: when its packets came
 * (RFC 8888, transport-wide feedback). The other way is rtcpeer_cc_limit.c. */

/* Time between two reports on arrivals: "a feedback interval of between 50
 * and 200 ms" works (RFC 8888 5), and NADA is built for 100 (RFC 8698). */
#define RTCPEER_CC_REPORT_MS 100
/* ---- arrivals ---- */

/* RFC 8888 3: this is the first thing done with a packet after SRTP. */
static void rtcpeer_cc_got_ccfb(rtcpeer* p, const rtcpeer_rx* x, u16 seq) {
  usz          i = (usz)(x - p->g.rx);
  rtcp_cc_log* l = &p->cc.rx[i];
  if (!rtcpeer_cc_has(p, i, RTCSDP_FB_CCFB)) {
    return;
  }
  if (l->ssrc != x->rtp.ssrc) {
    rtcp_cc_init(l, x->rtp.ssrc);
  }
  rtcp_cc_on_rtp(l, p->r->now_ms, seq, 0);
}

void rtcpeer_cc_got(rtcpeer* p, const rtcpeer_rx* x, const rtp_hdr* h) {
  u16 seq;
  rtcpeer_cc_got_ccfb(p, x, h->seq);
  if (rtcpeer_cc_tcc_of(h, p->g.line[x->line].tcc_ext, &seq)) {
    rtcp_cc_on_rtp(&p->cc.rx_all, p->r->now_ms, seq, 0);
    p->cc.rx_ssrc = x->rtp.ssrc;
  }
}

static int rtcpeer_cc_fresh(const rtcpeer* p) {
  int fresh = p->cc.rx_all.fresh;
  for (usz i = 0; i < RTCPEER_CC_RX; i++) {
    fresh |= p->cc.rx[i].fresh;
  }
  return fresh;
}

/* Time for the next report, or the last one did not fit into one packet. */
static int rtcpeer_cc_report_due(const rtcpeer* p) {
  return p->cc.rx_at || (rtcpeer_cc_fresh(p) &&
                         p->r->now_ms >= p->cc.rx_ms + RTCPEER_CC_REPORT_MS);
}

/* A source that is gone is no longer reported on, and nothing is in a way
 * that an offer since then did not agree on (RFC 8888 6). */
static void rtcpeer_cc_drop_gone(rtcpeer* p) {
  for (usz i = 0; i < RTCPEER_CC_RX; i++) {
    int on = rtcpeer_cc_has(p, i, RTCSDP_FB_CCFB) && p->g.rx[i].live;
    p->cc.rx[i].live &= on;
    p->cc.rx[i].fresh &= on;
  }
  p->cc.rx_all.fresh &= rtcpeer_cc_agreed(p, RTCSDP_FB_TCC);
}

static void rtcpeer_cc_report_put(rtcpeer* p, wired_obuf* out) {
  u64 now = p->r->now_ms;
  usz at  = p->cc.rx_at;
  rtcpeer_cc_drop_gone(p);
  if (!rtcpeer_cc_report_due(p)) {
    return;
  }
  p->cc.rx_ms = at ? p->cc.rx_ms : now;
  (void)rtcp_put_ccfb(
      out, p->g.rr_ssrc, now, rtcp_ntp(p->r->cfg.epoch_ms + now), p->cc.rx,
      RTCPEER_CC_RX, &at);
  p->cc.rx_at = (u8)(at % RTCPEER_CC_RX);
  (void)rtcp_put_tcc(
      out, p->g.rr_ssrc, p->cc.rx_ssrc, &p->cc.rx_all, &p->cc.rx_count);
}

/* ---- both ---- */

int rtcpeer_cc_fb_due(const rtcpeer* p) {
  return rtcpeer_cc_report_due(p) || rtcpeer_cc_limit_due(p);
}

void rtcpeer_cc_fb_put(rtcpeer* p, wired_obuf* out) {
  rtcpeer_cc_limit_put(p, out);
  rtcpeer_cc_report_put(p, out);
}
