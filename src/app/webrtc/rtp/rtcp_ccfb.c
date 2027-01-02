#include "app/webrtc/rtp/rtcp_ccfb.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

#define RTCP_CC_ATO_OVER 0x1ffe /* later than 8189/1024 s */
#define RTCP_CC_ATO_NONE 0x1fff /* arrived after the report's time */

/* Octets of l's block, filled to 32 bits. */
static usz rtcp_cc_block_len(const rtcp_cc_log* l) {
  return l->live ? 8 + (rtcp_cc_count(l) + 1) / 2 * 4 : 0;
}

static u16 rtcp_cc_ato(const rtcp_cc_ent* e, u64 now_ms) {
  if (e->ms > now_ms) {
    return RTCP_CC_ATO_NONE;
  }
  return (u16)u64_min((now_ms - e->ms) * 1024 / 1000, RTCP_CC_ATO_OVER);
}

static u16 rtcp_cc_encode(const rtcp_cc_log* l, u64 now_ms, u16 seq) {
  const rtcp_cc_ent* e = rtcp_cc_find(l, seq);
  if (!e) {
    return 0;
  }
  return (u16)(0x8000 | (e->ecn & 3) << 13 | rtcp_cc_ato(e, now_ms));
}

static void rtcp_cc_put16(wired_obuf* out, u16 v) {
  u8 b[2];
  be_put_be16(b, v);
  wired_obuf_put(out, wired_span_of(b, sizeof b));
}

/* l's block, and its next range: what follows hi. */
static void rtcp_cc_put_block(wired_obuf* out, rtcp_cc_log* l, u64 now_ms) {
  static const u8 zero[2] = {0};
  usz             n       = rtcp_cc_count(l);
  u16             begin   = (u16)(l->hi - (n ? n - 1 : 0));
  rtcp_cc_put16(out, (u16)(l->ssrc >> 16));
  rtcp_cc_put16(out, (u16)l->ssrc);
  rtcp_cc_put16(out, begin);
  rtcp_cc_put16(out, (u16)n);
  for (usz i = 0; i < n; i++) {
    rtcp_cc_put16(out, rtcp_cc_encode(l, now_ms, (u16)(begin + i)));
  }
  wired_obuf_put(out, wired_span_of(zero, n % 2 * 2));
  l->lo    = (u16)(l->hi + 1);
  l->fresh = 0;
}

/* Octets before and after the blocks. */
#define RTCP_CC_FRAME 12

/* The stream after the last one whose block fits, from at on. len: of the
 * blocks. */
static usz rtcp_cc_fit(
    const wired_obuf* out, const rtcp_cc_log* l, usz n, usz at, usz* len) {
  *len = 0;
  while (at < n &&
         obuf_fits(out, RTCP_CC_FRAME + *len + rtcp_cc_block_len(&l[at]))) {
    *len += rtcp_cc_block_len(&l[at++]);
  }
  return at;
}

static void rtcp_cc_put_blocks(
    wired_obuf* out, rtcp_cc_log* l, usz at, usz end, u64 now_ms) {
  for (; at < end; at++) {
    if (l[at].live) {
      rtcp_cc_put_block(out, &l[at], now_ms);
    }
  }
}

usz rtcp_put_ccfb(
    wired_obuf*  out,
    u32          sender,
    u64          now_ms,
    u64          ntp,
    rtcp_cc_log* l,
    usz          n,
    usz*         at) {
  u8  b[4];
  usz blocks, len;
  usz end = rtcp_cc_fit(out, l, n, *at, &blocks);
  if (!blocks) {
    *at = end; /* past the ones that are gone */
    return 0;
  }
  len = rtcp_put_fb_head(
      out, RTCP_FB(RTCP_PT_RTPFB, RTCP_FMT_CCFB), sender, 0, blocks);
  out->len -= 4; /* no single media source: the first block starts here */
  rtcp_cc_put_blocks(out, l, *at, end, now_ms);
  be_put_be32(b, (u32)(ntp >> 16));
  wired_obuf_put(out, wired_span_of(b, sizeof b));
  *at = end;
  return len;
}
