#include "app/webrtc/peer/rtcpeer_impl.h"

/* When RTCP goes to the browser. */

/* Room left for the SRTCP trailer. */
#define RTCPEER_RTCP_MAX (WIRED_RTC_MTU - SRTP_OVERHEAD_MAX)
/* How late a NACK or PLI is still useful: the browser keeps its packets
 * about that long. */
#define RTCPEER_FB_LATE_MS 500

typedef void (*rtcpeer_rep_fn)(rtcpeer_rep* c);

static void rtcpeer_rep_run(rtcpeer* p, rtcpeer_rep_fn fn) {
  u8          b[WIRED_RTC_MTU];
  rtcpeer_rep c = {.p = p, .o = obuf_of(b, RTCPEER_RTCP_MAX)};
  fn(&c);
  c.o.cap = sizeof b;
  rtcpeer_send_rtcp(p, &c.o);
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

static int rtcpeer_we_sent(const rtcpeer* p) {
  int we = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    we |= p->g.tx[i].rtp.packets != 0;
  }
  return we;
}

static u32 rtcpeer_they_sent(const rtcpeer* p) {
  u32 n = 0;
  for (usz i = 0; i < RTCPEER_IN; i++) {
    n += p->g.rx[i].live;
  }
  return n;
}

/* Without SRTP there are no keys and no sections. */
void rtcpeer_rtcp_tick(rtcpeer* p) {
  static const rtcpeer_rep_fn fn[3] = {
      [RTCPTM_REGULAR]  = rtcpeer_rep_regular,
      [RTCPTM_FEEDBACK] = rtcpeer_rep_feedback};
  int we = rtcpeer_we_sent(p), due;
  if (!p->g.out.profile) {
    return;
  }
  rtcptm_members(&p->g.tm, p->r->now_ms, 2, rtcpeer_they_sent(p) + (u32)we, we);
  due = rtcpeer_rtcp_due(p, rtcpeer_fb_due(p));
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
