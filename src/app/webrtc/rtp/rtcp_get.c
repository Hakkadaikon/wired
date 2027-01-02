#include "app/webrtc/rtp/rtcp.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* Reading SR, RR, SDES and BYE (RFC 3550 6.4-6.6). */

#define RTCP_RB_LEN 24
#define RTCP_SR_INFO 24 /* SSRC and sender information */

/* Octets before the report blocks, or 0 when p is no report. */
static usz rtcp_rb_base(const rtcp_pkt* p) {
  if (p->pt == RTCP_PT_SR) {
    return RTCP_SR_INFO;
  }
  return p->pt == RTCP_PT_RR ? 4 : 0;
}

/* p is a report and holds the blocks its RC promises. */
static int rtcp_report_ok(const rtcp_pkt* p) {
  usz base = rtcp_rb_base(p);
  return base && p->body.n >= base + (usz)RTCP_RB_LEN * p->count;
}

int rtcp_get_sender(const rtcp_pkt* p, u32* ssrc) {
  if (!rtcp_report_ok(p)) {
    return 0;
  }
  *ssrc = be_get_be32(p->body.p);
  return 1;
}

int rtcp_get_sr(const rtcp_pkt* p, rtcp_sr* sr) {
  const u8* b = p->body.p;
  if (p->pt != RTCP_PT_SR || !rtcp_report_ok(p)) {
    return 0;
  }
  sr->ssrc    = be_get_be32(b);
  sr->ntp     = be_get_be64(b + 4);
  sr->rtp_ts  = be_get_be32(b + 12);
  sr->packets = be_get_be32(b + 16);
  sr->octets  = be_get_be32(b + 20);
  return 1;
}

int rtcp_get_rb(const rtcp_pkt* p, usz i, rtcp_rb* rb) {
  if (i >= p->count || !rtcp_report_ok(p)) {
    return 0;
  }
  const u8* b  = p->body.p + rtcp_rb_base(p) + RTCP_RB_LEN * i;
  u32       v  = be_get_be32(b + 4);
  rb->ssrc     = be_get_be32(b);
  rb->fraction = (u8)(v >> 24);
  rb->lost     = (i32)(v << 8) >> 8; /* sign-extend 24 bits */
  rb->max_seq  = be_get_be32(b + 8);
  rb->jitter   = be_get_be32(b + 12);
  rb->lsr      = be_get_be32(b + 16);
  rb->dlsr     = be_get_be32(b + 20);
  return 1;
}

int rtcp_get_bye(const rtcp_pkt* p, usz i, u32* ssrc) {
  if (i >= p->count || p->body.n < 4 * (usz)p->count) {
    return 0;
  }
  *ssrc = be_get_be32(p->body.p + 4 * i);
  return p->pt == RTCP_PT_BYE;
}

/* The SDES item at off ends inside b and is not the end of the list. */
static int rtcp_item_ok(wired_span b, usz off) {
  return off + 2 <= b.n && b.p[off] != 0 && off + 2 + b.p[off + 1] <= b.n;
}

/* Look for type in the item list that starts at *off; otherwise *off moves
 * to the list's end (RFC 3550 6.5: a zero octet, filled to 32 bits). */
static int rtcp_items_find(wired_span b, usz* off, u8 type, wired_span* text) {
  for (; rtcp_item_ok(b, *off); *off += 2 + (usz)b.p[*off + 1]) {
    if (b.p[*off] == type) {
      *text = wired_span_of(b.p + *off + 2, b.p[*off + 1]);
      return 1;
    }
  }
  return 0;
}

/* Where the list ends whose item off is. */
static usz rtcp_items_end(wired_span b, usz off) {
  while (rtcp_item_ok(b, off)) {
    off += 2 + (usz)b.p[off + 1];
  }
  return off;
}

/* The chunk after the item list that ends at off; an item cut off by the
 * end stops the whole walk. */
static usz rtcp_chunk_next(wired_span b, usz off) {
  return off < b.n && b.p[off] == 0 ? (off / 4 + 1) * 4 : b.n;
}

static int rtcp_sdes_more(const rtcp_pkt* p, usz off) {
  return p->pt == RTCP_PT_SDES && off + 4 <= p->body.n;
}

int rtcp_sdes_next(
    const rtcp_pkt* p, usz* off, u8 type, u32* ssrc, wired_span* text) {
  int found = 0;
  while (!found && rtcp_sdes_more(p, *off)) {
    *ssrc = be_get_be32(p->body.p + *off);
    *off += 4;
    found = rtcp_items_find(p->body, off, type, text);
    *off  = rtcp_chunk_next(p->body, rtcp_items_end(p->body, *off));
  }
  return found;
}

int rtcp_get_sdes(const rtcp_pkt* p, u32 ssrc, u8 type, wired_span* text) {
  usz off = 0;
  u32 of;
  while (rtcp_sdes_next(p, &off, type, &of, text)) {
    if (of == ssrc) {
      return 1;
    }
  }
  return 0;
}
