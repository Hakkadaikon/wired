#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* ---- limits of the offer ---- */

/* A bucket that gets rate per ms and holds a second of it. 1 = there is
 * something left. A frame that is begun is finished: it may leave a debt,
 * and the next one waits until that is paid. */
static int rtcpeer_cc_left(rtcpeer_cc_cap* c, u64 now_ms, u64 rate) {
  i64 full = (i64)rate * 1000;
  i64 sum  = c->left + (i64)(rate * u64_min(now_ms - c->ms, 60000));
  c->left  = sum > full ? full : sum;
  c->ms    = now_ms;
  return c->left > 0;
}

u32 rtcpeer_cc_max(const rtcpeer_line* l) {
  return (u32)u64_min(l->max_bps, l->opus_bps ? l->opus_bps : RTCSDP_BW_NONE);
}

int rtcpeer_cc_below(rtcpeer* p, usz m) {
  u32 max = rtcpeer_cc_max(&p->g.line[m]);
  return max == RTCSDP_BW_NONE ||
         rtcpeer_cc_left(&p->cc.tx[m].cap, p->r->now_ms, max);
}

/* Octets of header, MID and tag around a payload. */
#define RTCPEER_CC_AROUND 30

/* They do not count against maxaveragebitrate, the rate of Opus itself (RFC
 * 7587 3.1.1). */
static u32 rtcpeer_cc_around(const rtcpeer_line* l) {
  return l->opus_bps && l->opus_bps <= l->max_bps ? 0 : RTCPEER_CC_AROUND;
}

int rtcpeer_cc_charge(rtcpeer* p, usz m, wired_span payload) {
  u32 around = rtcpeer_cc_around(&p->g.line[m]);
  p->cc.tx[m].cap.left -= (i64)(payload.n + around) * 8000;
  return 1;
}

/* A tenth more than max-fr (RFC 7741 6.1): frame times are not exact. */
int rtcpeer_cc_frames(rtcpeer* p, usz m) {
  rtcpeer_cc_cap* c  = &p->cc.tx[m].frames;
  u32             fr = p->g.line[m].max_fr;
  int             ok = !fr || rtcpeer_cc_left(c, p->r->now_ms, 11 * (u64)fr);
  c->left -= 10000;
  return ok;
}

/* ---- key frames ---- */

/* 1 = no larger than max-fs macroblocks (RFC 7741 6.1). */
int rtcpeer_cc_fits(const rtcpeer_line* l, const vp8pl_info* f) {
  u32 fs = (((u32)f->width + 15) / 16) * (((u32)f->height + 15) / 16);
  return !l->max_fs || fs <= l->max_fs;
}
