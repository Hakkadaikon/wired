#include "app/webrtc/demux/rtcdemux.h"
#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Datagrams in. DTLS and SRTP do not say whose they are; the address does,
 * and when several peers share one, the keys. */

typedef struct {
  const rtcaddr* from;
  wired_span     dg;
  int            dtls;
} rtcpeer_dg;

static int rtcpeer_feed(rtcpeer* p, wired_mspan dg, int dtls) {
  return dtls ? rtcpeer_on_dtls(p, dg) : rtcpeer_on_srtp(p, dg);
}

/* Decryption works in place and may spoil what it does not open, so each
 * peer gets its own copy. @return 1 when the datagram is surely p's */
static int rtcpeer_try(rtcpeer* p, const rtcpeer_dg* d) {
  u8  b[WIRED_RTC_DGRAM_MAX];
  int mine = 0;
  bytes_memcpy(b, d->dg.p, d->dg.n);
  if (rtcpeer_begin(p)) {
    mine = rtcpeer_feed(p, wired_mspan_of(b, d->dg.n), d->dtls);
  }
  if (mine) {
    rtcpeer_spoke(p, d->from);
  }
  rtcpeer_end(p);
  return mine;
}

static int rtcpeer_maybe(const rtcpeer* p, const rtcpeer_dg* d, int up) {
  return p->used && p->g.up == up && rtcpeer_at(p, d->from);
}

/* 0 = not for p, 1 = maybe, 2 = surely */
static int rtcpeer_ask(rtcpeer* p, const rtcpeer_dg* d, int up) {
  return rtcpeer_maybe(p, d, up) ? 1 + rtcpeer_try(p, d) : 0;
}

/* Peers that are up come first and stop at the one it is for. Those still
 * in the handshake all see it: what is in the clear proves nobody's. */
static int rtcpeer_offer_to(wired_rtc* r, const rtcpeer_dg* d, int up) {
  int seen = 0;
  for (usz i = 0; i < r->n && seen < 2; i++) {
    seen = (int)u64_max((u64)seen, (u64)rtcpeer_ask(&r->slots[i], d, up));
  }
  return seen;
}

static void rtcpeer_on_secure(
    wired_rtc* r, const rtcaddr* from, wired_mspan dg, int dtls) {
  const rtcpeer_dg d  = {from, wired_span_of(dg.p, dg.n), dtls};
  int              up = rtcpeer_offer_to(r, &d, 1);
  if (up < 2) {
    up |= rtcpeer_offer_to(r, &d, 0);
  }
  r->counts.stray += up == 0;
}

static void rtcpeer_by_class(
    wired_rtc* r, const rtcaddr* from, wired_mspan dg, int c) {
  if (c == RTCDEMUX_STUN) {
    rtcpeer_on_stun(r, from, wired_span_of(dg.p, dg.n));
  } else if ((c == RTCDEMUX_DTLS) | (c == RTCDEMUX_RTP)) {
    rtcpeer_on_secure(r, from, dg, c == RTCDEMUX_DTLS);
  } else {
    r->counts.stray++;
  }
}

void wired_rtc_on_udp(
    wired_rtc* r, u64 now_ms, const rtcaddr* from, wired_mspan dg) {
  int c     = dg.n <= WIRED_RTC_DGRAM_MAX
                  ? rtcdemux_class(wired_span_of(dg.p, dg.n))
                  : RTCDEMUX_DROP;
  r->now_ms = u64_max(r->now_ms, now_ms);
  rtcpeer_by_class(r, from, dg, c);
}
