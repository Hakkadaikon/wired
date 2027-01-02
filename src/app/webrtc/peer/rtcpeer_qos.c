#include "app/webrtc/peer/rtcpeer_impl.h"

/* Marking of what is sent (RFC 8835 4.2, RFC 8837). */

/* RFC 8837 5, Table 1, by priority: audio, interactive video (of AF42 and
 * AF43, and of AF41 and AF42, the one less likely to be dropped), data. */
static const u8 rtcpeer_marks[WIRED_RTC_PRIOS][3] = {
    [WIRED_RTC_PRIO_LOW]      = {0, 0, 0},
    [WIRED_RTC_PRIO_VERY_LOW] = {1, 1, 1},
    [WIRED_RTC_PRIO_MEDIUM]   = {46, 36, 10},
    [WIRED_RTC_PRIO_HIGH]     = {46, 34, 18}};

u8 rtcpeer_q_of(const rtcpeer* p, usz m) {
  return p->g.line[m].kind == RTCSDP_AUDIO ? RTCPEER_Q_AUDIO : RTCPEER_Q_VIDEO;
}

static u32 rtcpeer_q_kinds(const rtcpeer* p) {
  u32 kinds = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    kinds |= 1u << p->g.line[i].kind;
  }
  return kinds;
}

/* "the agent SHOULD apply the same markings to Binding requests and
 * responses" as to data (RFC 8445 7.2.3, 7.3), and RTCP goes as the RTP it
 * is about (RFC 7657 5.4). Of several markings we take one: the audio's,
 * when there is audio, else the video's. */
static u8 rtcpeer_q_ctl(const rtcpeer* p) {
  u32 kinds = rtcpeer_q_kinds(p);
  if (kinds >> RTCSDP_AUDIO & 1) {
    return RTCPEER_Q_AUDIO;
  }
  return kinds >> RTCSDP_VIDEO & 1 ? RTCPEER_Q_VIDEO : RTCPEER_Q_DATA;
}

u8 rtcpeer_dscp(const rtcpeer* p, u8 what) {
  const wired_rtc_cfg* c       = &p->r->cfg;
  const u8             prio[3] = {c->audio_prio, c->video_prio, c->data_prio};
  u8                   q = what == RTCPEER_Q_CTL ? rtcpeer_q_ctl(p) : what;
  return rtcpeer_marks[prio[q]][q];
}
