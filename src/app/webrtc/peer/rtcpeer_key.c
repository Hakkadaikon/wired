#include "app/webrtc/peer/rtcpeer_impl.h"

/* Key frames the browser asks for: PLI and FIR. */

static void rtcpeer_key_tell(rtcpeer* p, usz m) {
  const wired_rtc_cb* cb = &p->r->cfg.cb;
  p->g.tx[m].key_due     = 0;
  p->g.tx[m].key_ms      = p->r->now_ms + WIRED_RTC_KEYREQ_MS;
  p->g.tx[m].key_at_ms   = p->r->now_ms;
  cb->on_keyreq(cb->ctx, rtcpeer_id(p), m);
}

/* "The sender MUST consider congestion control" (RFC 5104 4.3.1.2, also RFC
 * 4585 6.3.1): a key frame that could not be sent now is asked for when it
 * can. Each request is one the application may have to pass on to the sender of
 * the video, so they come at most every WIRED_RTC_KEYREQ_MS. */
static int rtcpeer_key_now(const rtcpeer* p, usz m) {
  const rtcpeer_tx* t = &p->g.tx[m];
  return (t->key_due & !p->g.ending) && p->r->now_ms >= t->key_ms &&
         rtcpeer_cc_takes_key(p, m);
}

void rtcpeer_key_tick(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_key_now(p, i)) {
      rtcpeer_key_tell(p, i);
    }
  }
}

void rtcpeer_key_want(rtcpeer* p, usz m) {
  const rtcpeer_line* l = &p->g.line[m];
  if (m < p->g.line_n) {
    p->g.tx[m].key_due = (l->kind == RTCSDP_VIDEO) & rtcpeer_sends(l);
  }
}

static void rtcpeer_key_asked(rtcpeer* p, usz m) {
  if (m < p->g.line_n) {
    rtcpeer_cc_tally(p, m)->pli_in++;
    rtcpeer_key_want(p, m);
  }
}

void rtcpeer_on_pli(rtcpeer* p, const rtcp_fb* fb) {
  rtcpeer_key_asked(p, rtcpeer_tx_of(p, fb->media));
}

/* Round trip assumed until one is measured. */
#define RTCPEER_RTT_GUESS_MS 250

/* RFC 5104 3.5.1.1: more than two round trips after its key frame, the
 * browser still asks: that one is lost. */
static int rtcpeer_key_lost(const rtcpeer* p, const rtcpeer_tx* t) {
  u32 rtt = p->g.rtt_ms ? p->g.rtt_ms : RTCPEER_RTT_GUESS_MS;
  return p->r->now_ms > t->key_at_ms + 2 * (u64)rtt;
}

/* RFC 5104 4.3.1.2: else the same command number is the same request. */
static int rtcpeer_fir_new(const rtcpeer* p, const rtcpeer_tx* t, u8 seq) {
  return t->fir != seq + 1 || rtcpeer_key_lost(p, t);
}

static void rtcpeer_fir(rtcpeer* p, const rtcp_fir* f) {
  usz m = rtcpeer_tx_of(p, f->ssrc);
  if (m < p->g.line_n && rtcpeer_fir_new(p, &p->g.tx[m], f->seq)) {
    p->g.tx[m].fir = (u16)(f->seq + 1);
    rtcpeer_key_asked(p, m);
  }
}

void rtcpeer_on_fir(rtcpeer* p, const rtcp_fb* fb) {
  rtcp_fir f;
  for (usz i = 0; rtcp_get_fir(fb, i, &f); i++) {
    rtcpeer_fir(p, &f);
  }
}
