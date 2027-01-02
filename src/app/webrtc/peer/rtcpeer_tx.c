#include "app/webrtc/peer/rtcpeer_impl.h"

/* SRTP and SRTCP out. */

/* A receiver takes a jump for loss up to 2^15 numbers (RFC 3711 3.3.1), so
 * what is left out between two packets stays far below. */
#define RTCPEER_SKIPS 1000

/* Octets of the elements of a header extension: the MID and a transport-wide
 * number. */
#define RTCPEER_EXT_MAX (1 + RTCSDP_MID_MAX + 3)
_Static_assert(
    RTP_FIXED_HDR + 4 + RTCPEER_EXT_MAX + WIRED_RTC_PAYLOAD_MAX <=
        WIRED_RTC_MTU,
    "every payload that is taken fits");

/* The element of RFC 9143 15.2 in the one-byte form of RFC 8285 4.2, until
 * the browser shows that it knows the SSRC. */
static int rtcpeer_names_mid(const rtcpeer* p, usz m) {
  const rtcpeer_line* l = &p->g.line[m];
  return !p->g.tx[m].named && l->mid_ext && l->mid_n;
}

static usz rtcpeer_put_mid(const rtcpeer* p, usz m, u8* b) {
  const rtcpeer_line* l = &p->g.line[m];
  if (!rtcpeer_names_mid(p, m)) {
    return 0;
  }
  b[0] = (u8)(l->mid_ext << 4 | (l->mid_n - 1));
  bytes_memcpy(b + 1, l->mid, l->mid_n);
  return 1 + (usz)l->mid_n;
}

/* b has room for RTCPEER_EXT_MAX octets and holds them until h is written. */
static void rtcpeer_put_ext(rtcpeer* p, usz m, rtp_hdr* h, u8* b) {
  usz n = rtcpeer_put_mid(p, m, b);
  n += rtcpeer_cc_tcc_put(p, m, b + n);
  if (n) {
    h->ext_profile = 0xbede;
    h->ext         = wired_span_of(b, n);
  }
}

int rtcpeer_seal(rtcpeer* p, wired_obuf* o) {
  p->g.said = 1;
  return srtp_protect(&p->g.out, o->p, &o->len, o->cap);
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

/* The packet is protected where it leaves: the number of one that waits can
 * still go to another. */
static int rtcpeer_send(rtcpeer* p, usz m, u32 ts, rtp_hdr* h) {
  u8         b[WIRED_RTC_MTU], ext[RTCPEER_EXT_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  rtcpeer_put_ext(p, m, h, ext);
  rtptx_next(&p->g.tx[m].rtp, p->r->now_ms, ts, h);
  p->g.tx[m].skips = 0;
  (void)rtp_write(h, &o);
  rtcpeer_note_key(p, m, h->payload);
  return rtcpeer_cc_out(p, m, h->seq, &o, h->payload.n);
}

static int rtcpeer_can_send(const rtcpeer* p, usz m) {
  return p->g.up && m < p->g.line_n && rtcpeer_sends(&p->g.line[m]);
}

static int rtcpeer_send_ok(rtcpeer* p, usz m, wired_span payload) {
  return rtcpeer_can_send(p, m) && payload.n - 1 < WIRED_RTC_PAYLOAD_MAX &&
         rtcpeer_cc_admit(p, m, payload);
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

/* A section that was cut goes on with a key frame: nothing is missing
 * before it, and a gap would only make the browser ask. */
static int rtcpeer_may_skip(const rtcpeer* p, usz m) {
  return p->g.tx[m].skips < RTCPEER_SKIPS && !rtcpeer_cc_cut(p, m);
}

static void rtcpeer_skip(rtcpeer* p, usz m) {
  rtcpeer_tx* t = &p->g.tx[m];
  if (rtcpeer_may_skip(p, m)) {
    t->skips++;
    t->rtp.seq++;
    rtcpeer_cc_skipped(p, m);
  }
}

void wired_rtc_skip_seq(wired_rtc* r, usz peer, usz m) {
  rtcpeer* p = rtcpeer_of(r, peer);
  if (p && rtcpeer_can_send(p, m)) {
    rtcpeer_skip(p, m);
  }
}

/* RFC 4585 6.2.1; the packet as it was, since another under the same number
 * would repeat its IV (RFC 3711 9.1). */
void rtcpeer_again(rtcpeer* p, usz m, u16 seq) {
  wired_span pkt = wired_span_of(0, 0);
  if (rtcpeer_cc_room(p, m)) {
    pkt = rtptx_hist_get(&p->g.tx[m].hist, p->r->now_ms, p->g.rtt_ms, seq);
  }
  if (pkt.n) {
    rtcpeer_cc_again(p, m, seq, pkt);
  }
}

void rtcpeer_send_rtcp(rtcpeer* p, wired_obuf* b) {
  if (b->len && srtcp_protect(&p->g.out, b->p, &b->len, b->cap)) {
    p->g.said = 1;
    rtcptm_count(&p->g.tm, b->len);
    rtcpeer_emit(p, RTCPEER_Q_CTL, wired_span_of(b->p, b->len));
  }
}
