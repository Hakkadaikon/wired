#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What is sent at all. A relay cannot make a stream smaller. It can leave a
 * part of it out, and VP8 then needs a key frame to go on: so a section is
 * cut at the start of a frame and comes back with a whole key frame. */

/* ---- the queue ---- */

/* Octets of the section that has most of them waiting. */
static u32 rtcpeer_cc_most(const rtcpeer* p) {
  u32 most = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    most = (u32)u64_max(most, p->cc.tx[i].q_oct);
  }
  return most;
}

/* Video waits too long, and this section more than any other: a screen goes
 * before the cameras do. */
static int rtcpeer_cc_late(const rtcpeer* p, usz m) {
  return rtcpeer_cc_wait(p) >= RTCPEER_CC_LATE_MS &&
         p->cc.tx[m].q_oct == rtcpeer_cc_most(p);
}

/* Without a queue the debt tells: a quarter of a second of it. */
static int rtcpeer_cc_broke(const rtcpeer* p, usz m) {
  return !p->g.tx[m].hist.n &&
         p->cc.tokens < -(i64)rtcpeer_cc_bps(p) * (RTCPEER_CC_LATE_MS / 4);
}

/* No room for another packet: a quarter of the memory stays for what was
 * sent and may be asked for again. A number that was left out takes a place,
 * too. */
static int rtcpeer_cc_full(const rtcpeer* p, usz m) {
  const rtcpeer_cc_tx* t    = &p->cc.tx[m];
  usz                  n    = p->g.tx[m].hist.n;
  u16                  span = (u16)(p->g.tx[m].rtp.seq - t->next);
  return t->q_n && span >= n - n / 4;
}

/* ---- packets ---- */

int rtcpeer_cc_room(const rtcpeer* p, usz m) {
  return p->g.tx[m].hist.n && !rtcpeer_cc_stopped(p, m) &&
         p->cc.tokens > -(i64)rtcpeer_cc_bps(p) * (RTCPEER_CC_LATE_MS / 4);
}

static int rtcpeer_cc_start_ok(rtcpeer* p, usz m) {
  int late = rtcpeer_cc_late(p, m) | rtcpeer_cc_broke(p, m);
  return !(late | !rtcpeer_cc_below(p, m)) && rtcpeer_cc_frames(p, m);
}

static int rtcpeer_cc_key_ok(rtcpeer* p, usz m, const vp8pl_info* f) {
  if (!rtcpeer_cc_takes_key(p, m) || !rtcpeer_cc_fits(&p->g.line[m], f)) {
    return 0;
  }
  rtcpeer_cc_uncut(p, m);
  return 1;
}

/* The first packet of a frame: of a key frame, or of one that builds on what
 * went before. */
static int rtcpeer_cc_frame(rtcpeer* p, usz m, const vp8pl_info* f) {
  int ok = f->key ? rtcpeer_cc_key_ok(p, m, f) : !p->cc.tx[m].cut;
  return ok && rtcpeer_cc_start_ok(p, m);
}

static int rtcpeer_cc_part(rtcpeer* p, usz m, wired_span payload) {
  vp8pl_info f;
  return vp8pl_look(payload, &f) ? rtcpeer_cc_frame(p, m, &f)
                                 : !p->cc.tx[m].cut;
}

static int rtcpeer_cc_video(rtcpeer* p, usz m, wired_span payload) {
  int ok = rtcpeer_cc_part(p, m, payload) && !rtcpeer_cc_full(p, m);
  return ok ? rtcpeer_cc_charge(p, m, payload) : rtcpeer_cc_do_cut(p, m);
}

/* Voice is small and comes first: only the limits of the offer, its share of
 * b=CT among them, and the breaker hold it back. */
static int rtcpeer_cc_voice_room(const rtcpeer* p) {
  return p->g.ct_bps == RTCSDP_BW_NONE ||
         p->cc.tokens > -(i64)rtcpeer_cc_bps(p) * 900;
}

static int rtcpeer_cc_voice(rtcpeer* p, usz m, wired_span payload) {
  return rtcpeer_cc_voice_room(p) && rtcpeer_cc_below(p, m) &&
         rtcpeer_cc_charge(p, m, payload);
}

/* One or the other by class: also where the section is stopped, video has to
 * be cut. */
static int rtcpeer_cc_stop(rtcpeer* p, usz m, wired_span payload) {
  (void)payload;
  return rtcpeer_cc_kind(p, m) == RTCPEER_CC_VIDEO ? rtcpeer_cc_do_cut(p, m)
                                                   : 0;
}

int rtcpeer_cc_admit(rtcpeer* p, usz m, wired_span payload) {
  static int (*const fn[RTCPEER_CC_KINDS])(rtcpeer*, usz, wired_span) = {
      [RTCPEER_CC_AUDIO] = rtcpeer_cc_voice,
      [RTCPEER_CC_VIDEO] = rtcpeer_cc_video};
  rtcpeer_cc_take(p);
  return (
      rtcpeer_cc_stopped(p, m) ? rtcpeer_cc_stop : fn[rtcpeer_cc_kind(p, m)])(
      p, m, payload);
}
