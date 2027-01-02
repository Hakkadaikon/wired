#include "app/webrtc/rtp/rtcp.h"

#include "app/webrtc/rtp/rtcp_tcc.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* Compound structure (RFC 3550 6.1, Appendix A.2). Packet contents are read
 * in rtcp_get.c and rtcp_fb.c and written in rtcp_put.c and rtcp_fb.c. */

static int rtcp_head_ok(wired_span dg, usz off) {
  return off + 4 <= dg.n && dg.p[off] >> 6 == 2;
}

/* Octets of the packet at off, or 0 when its header or body passes the
 * end or its version is not 2. */
static usz rtcp_pkt_len(wired_span dg, usz off) {
  if (!rtcp_head_ok(dg, off)) {
    return 0;
  }
  usz n = 4 * ((usz)be_get_be16(dg.p + off + 2) + 1);
  return n <= dg.n - off ? n : 0;
}

/* Transport-wide feedback ends where its last time ends; browsers set P for
 * the one to three octets up to the next 32 bits. */
static usz rtcp_pad_unit(const u8* p) {
  return (p[0] & 0x1f) == RTCP_FMT_TCC && p[1] == RTCP_PT_RTPFB ? 1 : 4;
}

static int rtcp_pad_ok(usz pad, usz body, usz unit) {
  return pad - 1 < body && pad % unit == 0;
}

/* Padding octets of the n-octet packet p, a multiple of its unit that leaves
 * the header (RFC 3550 6.4.1); n when the count is anything else. */
static usz rtcp_pad_len(const u8* p, usz n) {
  if (!(p[0] & 0x20)) {
    return 0;
  }
  return rtcp_pad_ok(p[n - 1], n - 4, rtcp_pad_unit(p)) ? p[n - 1] : n;
}

int rtcp_next(wired_span dg, usz* off, rtcp_pkt* p) {
  usz       n   = rtcp_pkt_len(dg, *off);
  const u8* q   = dg.p + *off;
  usz       pad = n ? rtcp_pad_len(q, n) : 0;
  if (pad == n) {
    return 0;
  }
  p->pt    = q[1];
  p->count = q[0] & 0x1f;
  p->body  = wired_span_of(q + 4, n - 4 - pad);
  *off += n;
  return 1;
}

/* P is set on a packet that is not the last one. */
static int rtcp_pad_early(wired_span dg, usz at, usz next) {
  return (dg.p[at] & 0x20) && next < dg.n;
}

/* Walk dg from *off; 1 when a packet was read and its P bit is in place. */
static int rtcp_check_one(wired_span dg, usz* off) {
  rtcp_pkt p;
  usz      at = *off;
  return rtcp_next(dg, off, &p) && !rtcp_pad_early(dg, at, *off);
}

/* A compound starts with an SR or RR whose P bit is 0. */
static int rtcp_first_ok(wired_span dg) {
  return dg.p[1] >> 1 == RTCP_PT_SR / 2 && !(dg.p[0] & 0x20);
}

/* The packets fill dg exactly. */
static int rtcp_walk_ok(wired_span dg) {
  usz off = 0;
  while (off < dg.n) {
    if (!rtcp_check_one(dg, &off)) {
      return 0;
    }
  }
  return dg.n != 0;
}

int rtcp_check(wired_span dg, int rsize) {
  return rtcp_walk_ok(dg) && (rsize || rtcp_first_ok(dg));
}
