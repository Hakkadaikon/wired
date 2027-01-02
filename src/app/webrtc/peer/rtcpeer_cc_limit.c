#include "app/webrtc/peer/rtcpeer_impl.h"

/* The most the browser shall send (goog-remb). */

/* Time between two REMBs with the same value; one may be lost. */
#define RTCPEER_CC_REMB_MS 1000
/* Times the end of all limits is said. */
#define RTCPEER_CC_REMB_ENDS 3
/* A section without a limit, where another one has one, and no limit at
 * all. */
#define RTCPEER_CC_FREE_KBPS 2500
#define RTCPEER_CC_OPEN_KBPS 50000
/* Room for the audio, which the browser takes out of the same value. */
#define RTCPEER_CC_VOICE_KBPS 64

/* ---- the value ---- */

/* The browser can be asked about the section: it sends video there. */
static int rtcpeer_cc_askable(const rtcpeer_line* l) {
  return l->kind == RTCSDP_VIDEO && rtcpeer_receives(l) &&
         (l->fb & RTCSDP_FB_REMB);
}

static int rtcpeer_cc_limit_video(const rtcpeer* p, usz i) {
  return p->g.rx[i].live && rtcpeer_cc_has(p, i, RTCSDP_FB_REMB);
}

static int rtcpeer_cc_limits(const rtcpeer* p) {
  u32 any = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    any |= p->cc.limit_kbps[i];
  }
  return any != 0;
}

static u64 rtcpeer_cc_limit_one(const rtcpeer* p, usz i) {
  u32 kbps = p->cc.limit_kbps[p->g.rx[i].line];
  return kbps ? kbps : RTCPEER_CC_FREE_KBPS;
}

static u64 rtcpeer_cc_limit_sum(const rtcpeer* p) {
  u64 kbps = RTCPEER_CC_VOICE_KBPS;
  for (usz i = RTCPEER_AUDIO_IN; i < RTCPEER_IN; i++) {
    kbps += rtcpeer_cc_limit_video(p, i) ? rtcpeer_cc_limit_one(p, i) : 0;
  }
  return kbps;
}

/* One value is for all the browser sends; it shares it out itself. */
static u64 rtcpeer_cc_limit_all(const rtcpeer* p) {
  return rtcpeer_cc_limits(p) ? rtcpeer_cc_limit_sum(p) : RTCPEER_CC_OPEN_KBPS;
}

/* The streams it is for. */
static usz rtcpeer_cc_limit_ssrc(const rtcpeer* p, u32* ssrc) {
  usz n = 0;
  for (usz i = RTCPEER_AUDIO_IN; i < RTCPEER_IN; i++) {
    if (rtcpeer_cc_limit_video(p, i)) {
      ssrc[n++] = p->g.rx[i].rtp.ssrc;
    }
  }
  return n;
}

/* There is a video stream the limit can name. */
static int rtcpeer_cc_limit_any(const rtcpeer* p) {
  int any = 0;
  for (usz i = RTCPEER_AUDIO_IN; i < RTCPEER_IN; i++) {
    any |= rtcpeer_cc_limit_video(p, i);
  }
  return any;
}

int rtcpeer_cc_limit_due(const rtcpeer* p) {
  return p->cc.remb_ms && p->r->now_ms >= p->cc.remb_ms &&
         rtcpeer_cc_limit_any(p);
}

/* Said again while there is a limit. The end of it is said a few times: the
 * browser would keep the limit if that were lost. */
static void rtcpeer_cc_limit_said(rtcpeer* p) {
  int more = rtcpeer_cc_limits(p);
  p->cc.remb_end += !more;
  more |= p->cc.remb_end < RTCPEER_CC_REMB_ENDS;
  p->cc.remb_ms = more ? p->r->now_ms + RTCPEER_CC_REMB_MS : 0;
}

static void rtcpeer_cc_limit_say(rtcpeer* p, wired_obuf* out) {
  u32 ssrc[RTCPEER_VIDEO_IN];
  u64 bps = rtcpeer_cc_limit_all(p) * 1000;
  usz n   = rtcpeer_cc_limit_ssrc(p, ssrc);
  if (rtcp_put_remb(out, p->g.rr_ssrc, bps, ssrc, n)) {
    rtcpeer_cc_limit_said(p);
  }
}

void rtcpeer_cc_limit_put(rtcpeer* p, wired_obuf* out) {
  if (rtcpeer_cc_limit_due(p)) {
    rtcpeer_cc_limit_say(p, out);
  }
}

static void rtcpeer_cc_limit_set(rtcpeer* p, usz m, u32 kbps) {
  if (p->cc.limit_kbps[m] != kbps) {
    p->cc.limit_kbps[m] = kbps;
    p->cc.remb_ms       = p->r->now_ms;
    p->cc.remb_end      = 0;
  }
}

/* Where nothing is sent there is no limit: none is always possible. */
static int rtcpeer_cc_limit(rtcpeer* p, usz m, u32 kbps) {
  if (m >= p->g.line_n || !rtcpeer_cc_askable(&p->g.line[m])) {
    return !kbps;
  }
  rtcpeer_cc_limit_set(p, m, kbps);
  return 1;
}

int wired_rtc_limit(wired_rtc* r, usz peer, usz m, u32 kbps) {
  rtcpeer* p = rtcpeer_of(r, peer);
  return p ? rtcpeer_cc_limit(p, m, kbps) : 0;
}

/* A section keeps its MID, or was rejected and had no limit: see
 * rtcpeer_follows. */
void rtcpeer_cc_limit_follow(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    if (!rtcpeer_cc_askable(&p->g.line[i])) {
      rtcpeer_cc_limit_set(p, i, 0);
    }
  }
}
