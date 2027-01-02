#include "app/webrtc/peer/rtcpeer_impl.h"
#include "app/webrtc/stun/stun.h"
#include "common/platform/rng/rng.h"

/* Keepalives of the selected pair (RFC 8445 11). */

/* Tr: the least RFC 8445 11 allows, and what it recommends. */
#define RTCPEER_TR_MS 15000

static int rtcpeer_quiet(const rtcpeer* p) {
  rtcaddr to;
  return p->r->now_ms >= p->g.sent_ms + RTCPEER_TR_MS &&
         icelite_selected(&p->g.ice, &to);
}

/* A Binding indication, with FINGERPRINT only. Nothing answers it, so the
 * transaction ID need not be kept. */
static int rtcpeer_indication(wired_obuf* o) {
  u8     txid[STUN_TXID];
  stun_w w;
  if (!rng_bytes(txid, sizeof txid)) {
    return 0;
  }
  stun_w_open(&w, o, STUN_BINDING_INDICATION, txid);
  return stun_w_close(&w);
}

void rtcpeer_keepalive(rtcpeer* p) {
  u8         b[ICELITE_OUT_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  if (rtcpeer_quiet(p) && rtcpeer_indication(&o)) {
    rtcpeer_emit(p, RTCPEER_Q_CTL, wired_span_of(b, o.len));
  }
}
