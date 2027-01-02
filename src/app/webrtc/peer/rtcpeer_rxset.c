#include "app/webrtc/peer/rtcpeer_impl.h"

/* Which of the peer's buffers serves which section. */

int rtcpeer_hears(const rtcpeer* p, const rtcpeer_rx* x) {
  return !p->g.ending && rtcpeer_receives(&p->g.line[x->line]);
}

/* A section whose kind changed needs a buffer of the other kind. */
static int rtcpeer_rx_suits(const rtcpeer* p, const rtcpeer_rx* x) {
  const rtcpeer_line* l = &p->g.line[x->line];
  return x->used & rtcpeer_receives(l) &
         ((l->kind == RTCSDP_VIDEO) == rtcpeer_is_video(p, x));
}

/* RFC 3264 8.2: what a section received goes with it. */
static void rtcpeer_rx_drop(rtcpeer* p) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    if (!rtcpeer_rx_suits(p, &p->g.rx[i])) {
      bytes_memset(&p->g.rx[i], 0, sizeof p->g.rx[i]);
    }
  }
}

/* Audio has the first ones. */
static rtcpeer_rx* rtcpeer_rx_free(rtcpeer* p, u8 kind) {
  usz i = (usz)(kind != RTCSDP_AUDIO) * RTCPEER_AUDIO_IN;
  while (i < RTCPEER_IN - 1 && p->g.rx[i].used) {
    i++; /* rtcpeer_lines left no more sections than there are */
  }
  return &p->g.rx[i];
}

static int rtcpeer_rx_lacks(rtcpeer* p, usz i) {
  return rtcpeer_receives(&p->g.line[i]) && !rtcpeer_rx_of(p, i);
}

/* Streams a browser may hold in one direction of SRTP stay within
 * SRTP_SSRC_MAX: later ones do not open. */
void rtcpeer_rx_settle(rtcpeer* p) {
  rtcpeer_rx_drop(p);
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_rx_lacks(p, i)) {
      rtcpeer_rx* x = rtcpeer_rx_free(p, p->g.line[i].kind);
      x->used       = 1;
      x->line       = (u8)i;
    }
  }
}
