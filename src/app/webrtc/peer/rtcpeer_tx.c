#include "app/webrtc/peer/rtcpeer_impl.h"

/* SRTP and SRTCP out. */

/* A receiver takes a jump for loss up to 2^15 numbers (RFC 3711 3.3.1), so
 * what is left out between two packets stays far below. */
#define RTCPEER_SKIPS 1000

/* The element of RFC 9143 15.2 in the one-byte form of RFC 8285 4.2, until
 * the browser shows that it knows the SSRC. b has room for it. */
static int rtcpeer_names_mid(const rtcpeer* p, usz m) {
  const rtcpeer_line* l = &p->g.line[m];
  return !p->g.tx[m].named && l->mid_ext && l->mid_n;
}

static void rtcpeer_put_mid(const rtcpeer* p, usz m, rtp_hdr* h, u8* b) {
  const rtcpeer_line* l = &p->g.line[m];
  if (rtcpeer_names_mid(p, m)) {
    b[0] = (u8)(l->mid_ext << 4 | (l->mid_n - 1));
    bytes_memcpy(b + 1, l->mid, l->mid_n);
    h->ext_profile = 0xbede;
    h->ext         = wired_span_of(b, 1 + (usz)l->mid_n);
  }
}

static int rtcpeer_seal(rtcpeer* p, wired_obuf* o) {
  p->g.said = 1;
  return srtp_protect(&p->g.out, o->p, &o->len, o->cap);
}

static void rtcpeer_keep(rtcpeer* p, usz m, u16 seq, wired_span pkt) {
  rtptx_hist* h = &p->g.tx[m].hist;
  if (h->n) {
    rtptx_hist_put(h, p->r->now_ms, seq, pkt);
  }
}

/* payload starts a VP8 key frame (RFC 7741 4.2, 4.3). */
static int rtcpeer_starts_key(wired_span payload) {
  vp8pl_desc d;
  return vp8pl_desc_read(payload, &d) && d.start &&
         vp8pl_is_key(bytes_sub(payload, d.len, payload.n));
}

static void rtcpeer_note_key(rtcpeer* p, usz m, wired_span payload) {
  if (p->g.line[m].kind == RTCSDP_VIDEO && rtcpeer_starts_key(payload)) {
    p->g.tx[m].key_at_ms = p->r->now_ms;
  }
}

/* A number that was given to a packet is never given to another one, also
 * when this one goes nowhere. */
static int rtcpeer_send(rtcpeer* p, usz m, u32 ts, rtp_hdr* h) {
  u8         b[WIRED_RTC_MTU], mid[1 + RTCSDP_MID_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  rtcpeer_put_mid(p, m, h, mid);
  rtptx_next(&p->g.tx[m].rtp, p->r->now_ms, ts, h);
  p->g.tx[m].skips = 0;
  if (!rtp_write(h, &o) || !rtcpeer_seal(p, &o)) {
    return 0;
  }
  rtcpeer_note_key(p, m, h->payload);
  rtcpeer_keep(p, m, h->seq, wired_span_of(b, o.len));
  rtcpeer_emit(p, wired_span_of(b, o.len));
  return 1;
}

static int rtcpeer_can_send(const rtcpeer* p, usz m) {
  return p->g.up && m < p->g.line_n && rtcpeer_sends(&p->g.line[m]);
}

static int rtcpeer_send_ok(const rtcpeer* p, usz m, wired_span payload) {
  return rtcpeer_can_send(p, m) && payload.n - 1 < WIRED_RTC_PAYLOAD_MAX;
}

static int rtcpeer_send_to(rtcpeer* p, usz m, u32 ts, rtp_hdr* h) {
  if (!rtcpeer_begin(p) || !rtcpeer_send_ok(p, m, h->payload)) {
    return 0;
  }
  h->pt = p->g.line[m].pt;
  return rtcpeer_send(p, m, ts, h);
}

int wired_rtc_send_rtp(
    wired_rtc* r, usz peer, usz m, u32 ts, int marker, wired_span payload) {
  rtcpeer* p  = rtcpeer_of(r, peer);
  rtp_hdr  h  = {.marker = marker != 0, .payload = payload};
  int      ok = 0;
  if (p) {
    ok = rtcpeer_send_to(p, m, ts, &h);
    rtcpeer_end(p);
  }
  return ok;
}

static void rtcpeer_skip(rtcpeer_tx* t) {
  if (t->skips < RTCPEER_SKIPS) {
    t->skips++;
    t->rtp.seq++;
  }
}

void wired_rtc_skip_seq(wired_rtc* r, usz peer, usz m) {
  rtcpeer* p = rtcpeer_of(r, peer);
  if (p && rtcpeer_can_send(p, m)) {
    rtcpeer_skip(&p->g.tx[m]);
  }
}

/* RFC 4585 6.2.1; the packet as it was, since another under the same number
 * would repeat its IV (RFC 3711 9.1). */
void rtcpeer_again(rtcpeer* p, usz m, u16 seq) {
  rtcpeer_tx* t = &p->g.tx[m];
  wired_span  pkt;
  if (!t->hist.n) {
    return;
  }
  pkt = rtptx_hist_get(&t->hist, p->r->now_ms, p->g.rtt_ms, seq);
  if (pkt.n) {
    rtcpeer_emit(p, pkt);
  }
}

void rtcpeer_send_rtcp(rtcpeer* p, wired_obuf* b) {
  if (b->len && srtcp_protect(&p->g.out, b->p, &b->len, b->cap)) {
    p->g.said = 1;
    rtcptm_count(&p->g.tm, b->len);
    rtcpeer_emit(p, wired_span_of(b->p, b->len));
  }
}
