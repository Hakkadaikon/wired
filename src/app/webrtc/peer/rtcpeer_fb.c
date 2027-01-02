#include "app/webrtc/peer/rtcpeer_impl.h"

/* What the browser is asked for: lost packets and key frames. */

/* Least time between two PLIs for a stream: a key frame needs a round trip
 * and its own length on the wire to arrive. */
#define RTCPEER_PLI_MS 500
/* A stream silent this long is paused; a PLI would start nothing. */
#define RTCPEER_QUIET_MS 2000
/* NACKed numbers per stream and packet: two full lists (4 octets each at
 * worst), the reports and their trailer stay within WIRED_RTC_MTU. */
#define RTCPEER_NACKS 40

static u8 rtcpeer_fb_of(const rtcpeer* p, const rtcpeer_rx* x) {
  return p->g.line[x->line].fb;
}

static int rtcpeer_heard(const rtcpeer* p, const rtcpeer_rx* x) {
  return x->live && p->r->now_ms < x->heard_ms + RTCPEER_QUIET_MS;
}

/* ---- key frames ---- */

static int rtcpeer_pli_due(const rtcpeer* p, const rtcpeer_rx* x) {
  return (x->vp8.need_key | x->ask) && p->r->now_ms >= x->pli_ms &&
         (rtcpeer_fb_of(p, x) & RTCSDP_FB_PLI);
}

static void rtcpeer_put_pli(rtcpeer* p, rtcpeer_rx* x, wired_obuf* out) {
  if (rtcpeer_pli_due(p, x) && rtcp_put_pli(out, p->g.rr_ssrc, x->rtp.ssrc)) {
    x->ask = 0;
    rtcpeer_cc_tally(p, x->line)->pli_out++;
    x->pli_ms = p->r->now_ms + RTCPEER_PLI_MS;
  }
}

/* ---- lost packets ---- */

static int rtcpeer_nack_due(const rtcpeer* p, const rtcpeer_rx* x) {
  const rtpnack* k   = &x->nack;
  int            due = 0;
  for (usz i = 0; i < k->n; i++) {
    due |= p->r->now_ms >= k->ent[i].next_ms;
  }
  return due && (rtcpeer_fb_of(p, x) & RTCSDP_FB_NACK);
}

static void rtcpeer_put_nack(rtcpeer* p, rtcpeer_rx* x, wired_obuf* out) {
  u16 seq[RTCPEER_NACKS];
  usz n;
  if (rtcpeer_nack_due(p, x)) {
    n = rtpnack_due(&x->nack, p->r->now_ms, p->g.rtt_ms, seq, RTCPEER_NACKS);
    rtcpeer_cc_tally(p, x->line)->nack_out += (u32)n;
    (void)rtcp_put_nack(out, p->g.rr_ssrc, x->rtp.ssrc, seq, n);
  }
}

/* ---- both ---- */

static int rtcpeer_rx_due(const rtcpeer* p, const rtcpeer_rx* x) {
  return rtcpeer_heard(p, x) &&
         (rtcpeer_pli_due(p, x) || rtcpeer_nack_due(p, x));
}

int rtcpeer_fb_due(const rtcpeer* p) {
  int due = 0;
  for (usz i = RTCPEER_AUDIO_IN; i < RTCPEER_IN; i++) {
    due |= rtcpeer_rx_due(p, &p->g.rx[i]);
  }
  return due;
}

void rtcpeer_fb_put(rtcpeer* p, wired_obuf* out) {
  for (usz i = RTCPEER_AUDIO_IN; i < RTCPEER_IN; i++) {
    if (rtcpeer_heard(p, &p->g.rx[i])) {
      rtcpeer_put_nack(p, &p->g.rx[i], out);
      rtcpeer_put_pli(p, &p->g.rx[i], out);
    }
  }
}

/* The next wired_rtc_tick sends it. A stream not started yet begins with a
 * key frame, and on audio nothing looks at the flag. */
void wired_rtc_ask_key(wired_rtc* r, usz peer, usz m) {
  rtcpeer*    p = rtcpeer_of(r, peer);
  rtcpeer_rx* x = p ? rtcpeer_rx_of(p, m) : 0;
  if (x) {
    x->ask = x->live;
  }
}
