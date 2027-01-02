#include "app/webrtc/peer/rtcpeer_impl.h"

/* When RTCP goes to the browser. */

/* Room left for the SRTCP trailer. */
#define RTCPEER_RTCP_MAX (WIRED_RTC_MTU - SRTP_OVERHEAD_MAX)
/* How late a NACK or PLI is still useful: the browser keeps its packets
 * about that long. */
#define RTCPEER_FB_LATE_MS 500

typedef void (*rtcpeer_rep_fn)(rtcpeer_rep* c);

static void rtcpeer_rep_for(rtcpeer* p, u32 left, rtcpeer_rep_fn fn) {
  u8          b[WIRED_RTC_MTU];
  rtcpeer_rep c = {.p = p, .o = obuf_of(b, RTCPEER_RTCP_MAX), .left = left};
  fn(&c);
  c.o.cap = sizeof b;
  rtcpeer_send_rtcp(p, &c.o);
}

static void rtcpeer_rep_run(rtcpeer* p, rtcpeer_rep_fn fn) {
  rtcpeer_rep_for(p, 0, fn);
}

static int rtcpeer_early(rtcpeer* p) {
  return rtcptm_early(&p->g.tm, p->r->now_ms, RTCPEER_FB_LATE_MS) == RTCPTM_SEND
             ? RTCPTM_FEEDBACK
             : RTCPTM_NONE;
}

static int rtcpeer_rtcp_due(rtcpeer* p, int waits) {
  int due = rtcptm_tick(&p->g.tm, p->r->now_ms, waits);
  return waits && due == RTCPTM_NONE ? rtcpeer_early(p) : due;
}

/* A session of RTP needs keys, and a section, be it inactive (RFC 3264 5.1).
 * Browsers agree on SRTP keys also when they only open a data channel. */
static int rtcpeer_has_rtp(const rtcpeer* p) {
  int has = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    has |= rtcpeer_is_media(&p->g.line[i]);
  }
  return has && p->g.out.profile;
}

static int rtcpeer_any_fb(const rtcpeer* p) {
  return rtcpeer_fb_due(p) | rtcpeer_cc_fb_due(p);
}

void rtcpeer_rtcp_tick(rtcpeer* p) {
  static const rtcpeer_rep_fn fn[3] = {
      [RTCPTM_REGULAR]  = rtcpeer_rep_regular,
      [RTCPTM_FEEDBACK] = rtcpeer_rep_feedback};
  int due;
  if (!rtcpeer_has_rtp(p)) {
    return;
  }
  rtcpeer_members(p);
  due = rtcpeer_rtcp_due(p, rtcpeer_any_fb(p));
  if (fn[due]) {
    rtcpeer_rep_run(p, fn[due]);
  }
}

/* RFC 3550 6.3.7: who never sent anything leaves without a word. */
void rtcpeer_rtcp_bye(rtcpeer* p) {
  if (p->g.said) {
    rtcpeer_rep_run(p, rtcpeer_rep_bye);
  }
}

/* RFC 3550 8.2 */
void rtcpeer_rtcp_left(rtcpeer* p, u32 ssrc) {
  if (p->g.said) {
    rtcpeer_rep_for(p, ssrc, rtcpeer_rep_left);
  }
}
