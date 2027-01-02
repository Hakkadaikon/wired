#include "app/webrtc/peer/rtcpeer_impl.h"

/* SRTP and SRTCP in, and the way of the media to the application. */

typedef struct {
  rtcpeer*    p;
  rtcpeer_rx* x;
} rtcpeer_sink;

/* ---- audio ---- */

static void rtcpeer_audio_out(void* ctx, const rtp_hdr* h, int gap) {
  const rtcpeer_sink* s  = ctx;
  const wired_rtc_cb* cb = &s->p->r->cfg.cb;
  (void)gap; /* the sequence numbers tell */
  if (!s->p->g.ending) {
    cb->on_rtp(cb->ctx, rtcpeer_id(s->p), s->x->line, h);
  }
}

/* ---- video ---- */

static void rtcpeer_frame_out(void* ctx, wired_span frame, u32 ts, int key) {
  const rtcpeer_sink* s  = ctx;
  const wired_rtc_cb* cb = &s->p->r->cfg.cb;
  (void)ts;
  if (!s->p->g.ending) {
    cb->on_frame(cb->ctx, rtcpeer_id(s->p), s->x->line, frame, key);
  }
}

static void rtcpeer_video_out(void* ctx, const rtp_hdr* h, int gap) {
  rtcpeer_sink*    s    = ctx;
  const vp8pl_sink sink = {s, rtcpeer_frame_out};
  vp8pl_rx_push(&s->x->vp8, h, gap, &sink);
}

/* ---- both ---- */

static rtpjb_sink rtcpeer_jb_sink(rtcpeer_sink* s) {
  return (rtpjb_sink){
      s, rtcpeer_is_video(s->p, s->x) ? rtcpeer_video_out : rtcpeer_audio_out};
}

static void rtcpeer_miss(rtcpeer* p, rtcpeer_rx* x, u16 seq) {
  if (rtcpeer_is_video(p, x) && !rtpnack_on_rtp(&x->nack, p->r->now_ms, seq)) {
    x->ask = 1;
  }
}

static void rtcpeer_take_rtp(
    rtcpeer* p, rtcpeer_rx* x, const rtp_hdr* h, wired_span pkt) {
  rtcpeer_sink s    = {p, x};
  rtpjb_sink   sink = rtcpeer_jb_sink(&s);
  if (!rtprx_on_rtp(&x->rtp, p->r->now_ms, h->seq, h->ts)) {
    return;
  }
  x->heard_ms = p->r->now_ms;
  rtcpeer_miss(p, x, h->seq);
  rtpjb_push(&x->jb, p->r->now_ms, pkt, &sink);
}

static rtcpeer_rx* rtcpeer_rtp_of(rtcpeer* p, const rtp_hdr* h) {
  rtcpeer_clash(p, h->ssrc);
  rtcpeer_heard_from(p, h->ssrc);
  return rtcpeer_route(p, h);
}

static void rtcpeer_on_rtp(rtcpeer* p, wired_span pkt) {
  rtp_hdr     h;
  rtcpeer_rx* x = rtp_parse(pkt, &h) ? rtcpeer_rtp_of(p, &h) : 0;
  if (x) {
    rtcpeer_take_rtp(p, x, &h, pkt);
  } else {
    p->r->counts.unrouted++;
  }
}

/* ---- SRTP ---- */

typedef int (*rtcpeer_open_fn)(srtp* s, u8* pkt, usz* len);
typedef void (*rtcpeer_plain_fn)(rtcpeer* p, wired_span pkt);

static const rtcpeer_open_fn rtcpeer_opens[2] = {
    srtp_unprotect, srtcp_unprotect};
static const rtcpeer_plain_fn rtcpeer_plains[2] = {
    rtcpeer_on_rtp, rtcpeer_on_rtcp};

/* RFC 5764 5.1.2: media before the keys is dropped. */
int rtcpeer_on_srtp(rtcpeer* p, wired_mspan dg) {
  int rtcp = rtp_is_rtcp(wired_span_of(dg.p, dg.n));
  usz n    = dg.n;
  if (!p->g.up) {
    return 0;
  }
  if (!rtcpeer_opens[rtcp](&p->g.in, dg.p, &n)) {
    p->r->counts.srtp_bad++;
    return 0;
  }
  rtcpeer_plains[rtcp](p, wired_span_of(dg.p, n));
  return 1;
}

static void rtcpeer_give_up(rtcpeer* p, rtcpeer_rx* x) {
  rtcpeer_sink s    = {p, x};
  rtpjb_sink   sink = rtcpeer_jb_sink(&s);
  if (x->live) {
    rtpjb_tick(&x->jb, p->r->now_ms, &sink);
  }
}

void rtcpeer_rx_tick(rtcpeer* p) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    rtcpeer_give_up(p, &p->g.rx[i]);
  }
}
