#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* The rate control of a peer, over all it is sent: every section shares one
 * path (BUNDLE). */

_Static_assert(RTCPEER_CC_RX == RTCPEER_IN, "a log for each stream");

void rtcpeer_cc_init(rtcpeer* p) {
  bytes_memset(&p->cc, 0, sizeof p->cc);
  rcrate_init(&p->cc.rate);
  p->last = (rtcpeer_cc_last){.any = 1, .id = rtcpeer_id(p)};
}

usz rtcpeer_cc_kind(const rtcpeer* p, usz m) {
  return p->g.line[m].kind == RTCSDP_AUDIO ? RTCPEER_CC_AUDIO
                                           : RTCPEER_CC_VIDEO;
}

/* What the sections may take together. */
static u64 rtcpeer_cc_all(const rtcpeer* p) {
  u64 sum = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    sum += rtcpeer_sends(&p->g.line[i]) ? rtcpeer_cc_max(&p->g.line[i]) : 0;
  }
  return sum;
}

/* b=CT is for all media together (RFC 8866 5.8). */
u32 rtcpeer_cc_bps(const rtcpeer* p) {
  u64 most = u64_min(p->g.ct_bps, rtcpeer_cc_all(p));
  return (u32)u64_min(rcrate_bps(&p->cc.rate), most);
}

/* ---- sections ---- */

/* The counters belong to one SSRC; a section that gets another one starts
 * over. */
static void rtcpeer_cc_tx_take(rtcpeer* p, usz m) {
  rtcpeer_cc_tx* t    = &p->cc.tx[m];
  u32            ssrc = p->g.tx[m].rtp.ssrc;
  if (t->ssrc != ssrc) {
    bytes_memset(t, 0, sizeof *t);
    t->ssrc = ssrc;
  }
}

void rtcpeer_cc_take(rtcpeer* p) {
  for (usz i = 0; i < RTCSDP_MEDIA_MAX; i++) {
    rtcpeer_cc_tx_take(p, i);
  }
}

/* ---- the path ---- */

/* The path check or the handshake may have measured the round trip. */
static void rtcpeer_cc_path(rtcpeer* p) {
  rcrate_init(&p->cc.rate);
  if (p->g.ice.rtt_ms) {
    rcrate_rtt(&p->cc.rate, p->g.ice.rtt_ms);
  }
  rtcpeer_cc_start(p);
  p->cc.iv_ms = p->r->now_ms;
}

void rtcpeer_cc_up(rtcpeer* p) { rtcpeer_cc_path(p); }

/* RFC 8085 3.1.1 */
void rtcpeer_cc_moved(rtcpeer* p) { rtcpeer_cc_path(p); }

/* ---- timers ---- */

/* Its rest is over: it goes on with a key frame, unless it is held. */
static int rtcpeer_cc_ready(const rtcpeer* p, usz m) {
  return rtcpeer_cc_cut(p, m) && rtcpeer_sends(&p->g.line[m]) &&
         rtcpeer_cc_takes_key(p, m);
}

static void rtcpeer_cc_revive(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_cc_ready(p, i)) {
      rtcpeer_key_want(p, i);
    }
  }
}

void rtcpeer_cc_tick(rtcpeer* p) {
  rtcpeer_cc_ticked(p);
  if (p->g.up) {
    rtcpeer_cc_breakers(p);
    rcrate_tick(&p->cc.rate, p->r->now_ms);
    rtcpeer_cc_drain(p);
    rtcpeer_cc_revive(p);
  }
}
