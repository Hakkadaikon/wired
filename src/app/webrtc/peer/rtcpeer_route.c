#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Which section an RTP packet belongs to (RFC 8843 9.2): its MID, else the
 * SSRC if it is known, else a payload type that only one section has. */

#define RTCPEER_NO_LINE ((usz) - 1)

/* ---- by MID ---- */

static int rtcpeer_mid_is(const rtcpeer_line* l, wired_span mid) {
  return l->mid_n && bytes_span_eq(mid, wired_span_of(l->mid, l->mid_n));
}

/* 2 = the packet names section l, 1 = another one, 0 = none */
static int rtcpeer_mid_of(const rtcpeer_line* l, const rtp_hdr* h) {
  wired_span mid;
  if (!l->mid_ext || !rtp_ext_find(h, l->mid_ext, &mid)) {
    return 0;
  }
  return 1 + rtcpeer_mid_is(l, mid);
}

static usz rtcpeer_by_mid(const rtcpeer* p, const rtp_hdr* h, int* named) {
  for (usz i = 0; i < p->g.line_n; i++) {
    int is = rtcpeer_mid_of(&p->g.line[i], h);
    *named |= is != 0;
    if (is == 2) {
      return i;
    }
  }
  return RTCPEER_NO_LINE;
}

/* ---- by SSRC ---- */

static usz rtcpeer_by_offer(const rtcpeer* p, u32 ssrc) {
  for (usz i = 0; i < p->g.line_n; i++) {
    if (u32_in(ssrc, p->g.line[i].ssrc, p->g.line[i].ssrc_n)) {
      return i;
    }
  }
  return RTCPEER_NO_LINE;
}

/* ---- by payload type ---- */

static int rtcpeer_line_pt(const rtcpeer_line* l, u8 pt) {
  return rtcpeer_receives(l) && l->pt == pt;
}

/* The first section from i on with pt, line_n = none. */
static usz rtcpeer_pt_from(const rtcpeer* p, u8 pt, usz i) {
  while (i < p->g.line_n && !rtcpeer_line_pt(&p->g.line[i], pt)) {
    i++;
  }
  return i;
}

static usz rtcpeer_by_pt(const rtcpeer* p, u8 pt) {
  usz n = p->g.line_n, at = rtcpeer_pt_from(p, pt, 0);
  return at < n && rtcpeer_pt_from(p, pt, at + 1) == n ? at : RTCPEER_NO_LINE;
}

static usz rtcpeer_by_rest(rtcpeer* p, const rtp_hdr* h) {
  const rtcpeer_rx* x = rtcpeer_rx_known(p, h->ssrc);
  usz               i = x ? x->line : rtcpeer_by_offer(p, h->ssrc);
  return i == RTCPEER_NO_LINE ? rtcpeer_by_pt(p, h->pt) : i;
}

/* ---- the stream ---- */

/* Any payload type of the codec, also of an earlier offer: the browser
 * changes over when it has the answer (RFC 3264 8.3.2). */
static int rtcpeer_fits(rtcpeer* p, const rtcpeer_rx* x, const rtp_hdr* h) {
  return x && p->g.pt_kind[h->pt & 127] == p->g.line[x->line].kind;
}

static rtcpeer_rx* rtcpeer_route_to(
    rtcpeer* p, usz line, const rtp_hdr* h, int named) {
  rtcpeer_rx* x = rtcpeer_rx_of(p, line);
  if (!rtcpeer_fits(p, x, h)) {
    return 0;
  }
  return rtcpeer_bound(p, x, h->ssrc, named) ? x : 0;
}

/* RFC 8843 9.2: a MID nobody has drops the packet. */
rtcpeer_rx* rtcpeer_route(rtcpeer* p, const rtp_hdr* h) {
  int named = 0;
  usz line  = rtcpeer_by_mid(p, h, &named);
  if (!named) {
    line = rtcpeer_by_rest(p, h);
  }
  return rtcpeer_route_to(p, line, h, named);
}
