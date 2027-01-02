#include "app/webrtc/peer/rtcpeer_impl.h"

/* The MID item of SDES: which section an SSRC belongs to, for a browser that
 * does not send the header extension (RFC 9143 9.2, 15.1). */

static int rtcpeer_cc_mid_is(const rtcpeer_line* l, wired_span mid) {
  return rtcpeer_receives(l) && l->mid_n &&
         bytes_span_eq(mid, wired_span_of(l->mid, l->mid_n));
}

static usz rtcpeer_cc_line(const rtcpeer* p, wired_span mid) {
  usz i = 0;
  while (i < p->g.line_n && !rtcpeer_cc_mid_is(&p->g.line[i], mid)) {
    i++;
  }
  return i;
}

/* A source is in one section: it leaves the one it was in. */
static void rtcpeer_cc_part_from(rtcpeer* p, const rtcpeer_rx* to, u32 ssrc) {
  rtcpeer_rx* x = rtcpeer_rx_known(p, ssrc);
  if (x && x != to) {
    x->live = x->known = 0;
  }
}

static int rtcpeer_cc_ours(const rtcpeer* p, u32 ssrc) {
  return ssrc == p->g.rr_ssrc || rtcpeer_tx_of(p, ssrc) < p->g.line_n;
}

/* "unless the packet is older than the packet that most recently updated the
 * mapping": rtcpeer_bound does not go back to the SSRC before. */
static void rtcpeer_cc_join(rtcpeer* p, rtcpeer_rx* x, u32 ssrc) {
  if (rtcpeer_bound(p, x, ssrc, 1)) {
    rtcpeer_cc_part_from(p, x, ssrc);
  }
}

void rtcpeer_named(rtcpeer* p, u32 ssrc, wired_span mid) {
  rtcpeer_rx* x = rtcpeer_rx_of(p, rtcpeer_cc_line(p, mid));
  if (x && !rtcpeer_cc_ours(p, ssrc)) {
    rtcpeer_cc_join(p, x, ssrc);
  }
}
