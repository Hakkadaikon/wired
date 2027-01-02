#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* The circuit breakers (RFC 8083) of a peer: one for the audio, one for the
 * video, and a media timeout for each section. */

/* A group of frames for the breaker. Key frames come on request only; a
 * source that is told of a lower rate follows within about a second. */
#define RTCPEER_CC_GOP_MS 1000

/* ---- too much loss ---- */

static void rtcpeer_cc_tripped(rtcpeer* p, usz kind) {
  (void)kind;
  p->r->counts.breakers++;
}

static u32 rtcpeer_cc_share(u32 lost, u32 expected) {
  return (u32)(((u64)lost << 16) / u64_max(expected, 1));
}

void rtcpeer_cc_congested(rtcpeer* p, usz k, u32 ms) {
  const rtcpeer_cc_sum* s  = &p->cc.sum[k];
  const rcbreak_iv      iv = {
      ms, s->packets, s->octets, rtcpeer_cc_share(s->lost, s->expected),
      p->cc.rate.rtt_ms};
  u32 gop = k == RTCPEER_CC_VIDEO ? RTCPEER_CC_GOP_MS : 20;
  if (rcbreak_report(&p->cc.brk[k], p->r->now_ms, &iv, gop)) {
    rtcpeer_cc_tripped(p, k);
  }
}

/* ---- no reports, no news ---- */

/* RTCP of any kind shows that the way back works (RFC 8083 4.1, 5). */
void rtcpeer_cc_heard(rtcpeer* p) {
  rcbreak_heard(&p->cc.brk[RTCPEER_CC_AUDIO]);
  rcbreak_heard(&p->cc.brk[RTCPEER_CC_VIDEO]);
}

void rtcpeer_cc_breakers(rtcpeer* p) {
  for (usz k = 0; k < RTCPEER_CC_KINDS; k++) {
    if (rcbreak_tick(&p->cc.brk[k], p->r->now_ms)) {
      rtcpeer_cc_tripped(p, k);
    }
  }
}

/* RFC 8083 4.5: a stop lasts as long as it took to find out. */
static void rtcpeer_cc_stop_for(rtcpeer* p, usz m, u32 ms) {
  if (ms) {
    p->cc.tx[m].stop_ms = p->r->now_ms + u64_max(ms, RCBREAK_RTCP_MS);
    p->r->counts.breakers++;
  }
}

/* RFC 8083 4.2, for a section that sent since the last block. */
void rtcpeer_cc_media(rtcpeer* p, usz m, u32 max_seq) {
  rtcpeer_cc_tx* t   = &p->cc.tx[m];
  u32            tdr = (u32)u64_min(p->r->now_ms - t->rb_ms, 60000);
  t->rb_ms           = p->r->now_ms;
  if (!t->sent) {
    rcbreak_cancel(&t->media);
    return;
  }
  rtcpeer_cc_stop_for(
      p, m, rcbreak_block(&t->media, max_seq, tdr, p->cc.rate.rtt_ms));
}
