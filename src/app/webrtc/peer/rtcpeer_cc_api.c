#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What the application asks about the rate. */

u32 wired_rtc_send_kbps(wired_rtc* r, usz peer) {
  const rtcpeer* p = rtcpeer_of(r, peer);
  return p && p->g.up ? rtcpeer_cc_bps(p) / 1000 : 0;
}

static int rtcpeer_cc_is_video(const rtcpeer_line* l) {
  return l->kind == RTCSDP_VIDEO && rtcpeer_sends(l);
}

static int rtcpeer_cc_wants(const rtcpeer* p, usz m) {
  return p->g.up && m < p->g.line_n && rtcpeer_cc_is_video(&p->g.line[m]);
}

int wired_rtc_wants_video(wired_rtc* r, usz peer, usz m) {
  const rtcpeer* p = rtcpeer_of(r, peer);
  return p && rtcpeer_cc_wants(p, m) && rtcpeer_cc_takes_key(p, m);
}

/* ---- counters ---- */

static const rtcpeer_cc_last* rtcpeer_cc_last_of(const wired_rtc* r, usz peer) {
  usz i = peer % WIRED_RTC_PEERS_MAX;
  return &r->slots[i < r->n ? i : 0].last;
}

int wired_rtc_tally_of(
    const wired_rtc* r, usz peer, int kind, wired_rtc_tally* out) {
  const rtcpeer_cc_last* l = rtcpeer_cc_last_of(r, peer);
  if (!l->any || l->id != peer) {
    return 0;
  }
  *out = l->tally[kind != 0];
  return 1;
}
