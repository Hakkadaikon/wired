#include "app/webrtc/peer/rtcpeer_impl.h"

/* The browser uses an SSRC of ours (RFC 3550 8.2): we say BYE for it and
 * take another. Our own packets that come back cannot look like this: they
 * are under the other direction's keys. */

/* The stream starts over under its new SSRC: the packets kept for NACKs
 * have the old one, and the browser learns the new one by MID. */
static void rtcpeer_tx_renew(rtcpeer* p, usz m) {
  rtcpeer_tx* t     = &p->g.tx[m];
  rtptx_slot* slots = t->hist.slots;
  usz         n     = t->hist.n;
  *t                = (rtcpeer_tx){.rtp.ssrc = t->rtp.ssrc};
  p->g.ending |= !rtcpeer_tx_init(p, m);
  rtptx_hist_init(&t->hist, slots, n);
  rtcpeer_key_want(p, m);
}

static void rtcpeer_rr_renew(rtcpeer* p) {
  u32 ssrc;
  p->g.ending |= !rtcpeer_draw_ssrc(p, &ssrc);
  p->g.rr_ssrc = ssrc;
}

void rtcpeer_clash(rtcpeer* p, u32 ssrc) {
  usz m = rtcpeer_tx_of(p, ssrc);
  if (m < p->g.line_n) {
    rtcpeer_rtcp_left(p, ssrc);
    rtcpeer_tx_renew(p, m);
  }
  if (ssrc == p->g.rr_ssrc) {
    rtcpeer_rtcp_left(p, ssrc);
    rtcpeer_rr_renew(p);
  }
}
