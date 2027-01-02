#include "app/webrtc/peer/rtcpeer_impl.h"

/* The streams a browser sends and their SSRCs. */

/* Before the first PLI the browser gets the time its first key frame
 * takes. */
#define RTCPEER_PLI_FIRST_MS 500

static int rtcpeer_is_stream(const rtcpeer_rx* x, u32 ssrc) {
  return x->live && x->rtp.ssrc == ssrc;
}

static int rtcpeer_was_stream(const rtcpeer_rx* x, u32 ssrc) {
  return x->known && x->rtp.ssrc == ssrc;
}

rtcpeer_rx* rtcpeer_rx_ssrc(rtcpeer* p, u32 ssrc) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    if (rtcpeer_is_stream(&p->g.rx[i], ssrc)) {
      return &p->g.rx[i];
    }
  }
  return 0;
}

rtcpeer_rx* rtcpeer_rx_known(rtcpeer* p, u32 ssrc) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    if (rtcpeer_was_stream(&p->g.rx[i], ssrc)) {
      return &p->g.rx[i];
    }
  }
  return 0;
}

static int rtcpeer_serves(const rtcpeer_rx* x, usz line) {
  return x->used && x->line == line;
}

rtcpeer_rx* rtcpeer_rx_of(rtcpeer* p, usz line) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    if (rtcpeer_serves(&p->g.rx[i], line)) {
      return &p->g.rx[i];
    }
  }
  return 0;
}

static void rtcpeer_bind_audio(rtcpeer* p, rtcpeer_rx* x, usz i) {
  rtpjb_init(
      &x->jb, p->st.audio[i], RTCPEER_AUDIO_SLOTS, RTCPEER_AUDIO_HOLD_MS);
}

static void rtcpeer_bind_video(rtcpeer* p, rtcpeer_rx* x, usz i) {
  rtpjb_init(
      &x->jb, p->st.video[i], RTCPEER_VIDEO_SLOTS, RTCPEER_VIDEO_HOLD_MS);
  rtpnack_init(&x->nack);
  vp8pl_rx_init(&x->vp8, wired_mspan_of(p->st.frame[i], RTCPEER_FRAME_MAX));
  x->pli_ms = p->r->now_ms + RTCPEER_PLI_FIRST_MS;
}

/* The section's packets come from ssrc from now on. */
static void rtcpeer_bind(rtcpeer* p, rtcpeer_rx* x, u32 ssrc) {
  usz i       = (usz)(x - p->g.rx);
  x->replaced = x->live;
  x->gone     = x->rtp.ssrc;
  x->known    = 1;
  x->live     = 1;
  x->alive_ms = p->r->now_ms;
  if (i < RTCPEER_AUDIO_IN) {
    rtprx_init(&x->rtp, ssrc, 48000);
    rtcpeer_bind_audio(p, x, i);
  } else {
    rtprx_init(&x->rtp, ssrc, 90000);
    rtcpeer_bind_video(p, x, i - RTCPEER_AUDIO_IN);
  }
}

/* A live section changes its SSRC only when a packet says so by MID, and
 * not back to the one before: that is a packet that was late. */
static int rtcpeer_may_bind(const rtcpeer_rx* x, u32 ssrc, int named) {
  int late = x->replaced && x->gone == ssrc;
  return !x->live | (named & !late);
}

int rtcpeer_bound(rtcpeer* p, rtcpeer_rx* x, u32 ssrc, int named) {
  if (rtcpeer_is_stream(x, ssrc)) {
    return 1;
  }
  if (!rtcpeer_may_bind(x, ssrc, named)) {
    return 0;
  }
  rtcpeer_bind(p, x, ssrc);
  return 1;
}
