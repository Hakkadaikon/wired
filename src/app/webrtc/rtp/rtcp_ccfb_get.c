#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "common/bytes/util/be.h"

/* Reading congestion control feedback (RFC 8888 3.1). */

static int rtcp_cc_is(const rtcp_pkt* p) {
  return p->pt == RTCP_PT_RTPFB && p->count == RTCP_FMT_CCFB && p->body.n >= 8;
}

/* Octets of the block region after the sender SSRC; 0 when p is no CCFB. */
static usz rtcp_cc_region(const rtcp_pkt* p) {
  return rtcp_cc_is(p) ? p->body.n - 8 : 0;
}

/* Octets of the block at q, or (usz)-1 for more metrics than allowed. */
static usz rtcp_cc_len(const u8* q) {
  usz n = be_get_be16(q + 6);
  return n > RTCP_CC_METRICS_MAX ? (usz)-1 : 8 + (n + 1) / 2 * 4;
}

int rtcp_cc_next(const rtcp_pkt* p, usz* off, rtcp_cc_block* b) {
  usz end = rtcp_cc_region(p);
  if (*off + 8 > end) {
    return 0;
  }
  const u8* q   = p->body.p + 4 + *off;
  usz       len = rtcp_cc_len(q);
  if (len > end - *off) {
    return 0;
  }
  b->ssrc    = be_get_be32(q);
  b->begin   = be_get_be16(q + 4);
  b->metrics = wired_span_of(q + 8, 2 * (usz)be_get_be16(q + 6));
  *off += len;
  return 1;
}

int rtcp_cc_time(const rtcp_pkt* p, u32* rts) {
  if (!rtcp_cc_is(p)) {
    return 0;
  }
  *rts = be_get_be32(p->body.p + p->body.n - 4);
  return 1;
}

int rtcp_cc_get(const rtcp_cc_block* b, usz i, rtcp_cc_metric* m) {
  if (i >= b->metrics.n / 2) {
    return 0;
  }
  u16 v       = be_get_be16(b->metrics.p + 2 * i);
  u16 mask    = (u16)(0 - (v >> 15)); /* R = 0: ignore the rest */
  m->received = (u8)(v >> 15);
  m->ecn      = (u8)(v >> 13 & 3 & mask);
  m->ato      = v & 0x1fff & mask;
  return 1;
}
