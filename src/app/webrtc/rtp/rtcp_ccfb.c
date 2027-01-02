#include "app/webrtc/rtp/rtcp_ccfb.h"

#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

#define RTCP_CC_ATO_OVER 0x1ffe /* later than 8189/1024 s */
#define RTCP_CC_ATO_NONE 0x1fff /* arrived after the report's time */

void rtcp_cc_init(rtcp_cc_log* l, u32 ssrc) {
  *l      = (rtcp_cc_log){0};
  l->ssrc = ssrc;
}

static rtcp_cc_ent* rtcp_cc_at(rtcp_cc_log* l, u16 seq) {
  return &l->ent[seq % RTCP_CC_LOG];
}

static int rtcp_cc_has(const rtcp_cc_ent* e, u16 seq) {
  return e->used && e->seq == seq;
}

/* A first copy is stored; a repeated one may only add a CE mark. */
static void rtcp_cc_store(rtcp_cc_ent* e, u64 now_ms, u16 seq, u8 ecn) {
  if (!rtcp_cc_has(e, seq)) {
    *e = (rtcp_cc_ent){now_ms, seq, ecn, 1};
  }
  if (ecn == 3) {
    e->ecn = 3;
  }
}

/* The next report covers seq too. */
static void rtcp_cc_widen(rtcp_cc_log* l, u16 seq) {
  if (rtp_seq_diff(seq, l->hi) > 0) {
    l->hi = seq;
  }
  if (rtp_seq_diff(seq, l->lo) < 0) {
    l->lo = seq;
  }
  l->fresh = 1;
}

/* Older than the log reaches: its entry may belong to a newer packet. */
static int rtcp_cc_old(const rtcp_cc_log* l, u16 seq) {
  return rtp_seq_diff(l->hi, seq) >= RTCP_CC_LOG;
}

void rtcp_cc_on_rtp(rtcp_cc_log* l, u64 now_ms, u16 seq, u8 ecn) {
  if (!l->live) {
    l->live = 1;
    l->lo   = seq;
    l->hi   = seq;
  }
  if (!rtcp_cc_old(l, seq)) {
    rtcp_cc_store(rtcp_cc_at(l, seq), now_ms, seq, ecn);
    rtcp_cc_widen(l, seq);
  }
}

/* Metrics the next report has for l: lo..hi, the newest RTCP_CC_LOG of them,
 * none without a new packet. */
static usz rtcp_cc_count(const rtcp_cc_log* l) {
  usz n = (usz)(u16)(l->hi - l->lo) + 1;
  return l->fresh ? (usz)u64_min(n, RTCP_CC_LOG) : 0;
}

/* Octets of l's block, filled to 32 bits. */
static usz rtcp_cc_block_len(const rtcp_cc_log* l) {
  return 8 + (rtcp_cc_count(l) + 1) / 2 * 4;
}

static u16 rtcp_cc_ato(const rtcp_cc_ent* e, u64 now_ms) {
  if (e->ms > now_ms) {
    return RTCP_CC_ATO_NONE;
  }
  return (u16)u64_min((now_ms - e->ms) * 1024 / 1000, RTCP_CC_ATO_OVER);
}

static u16 rtcp_cc_encode(rtcp_cc_log* l, u64 now_ms, u16 seq) {
  const rtcp_cc_ent* e = rtcp_cc_at(l, seq);
  if (!rtcp_cc_has(e, seq)) {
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

static usz rtcp_cc_blocks_len(const rtcp_cc_log* l, usz n) {
  usz len = 0;
  for (usz i = 0; i < n; i++) {
    len += rtcp_cc_block_len(&l[i]);
  }
  return len;
}

usz rtcp_put_ccfb(
    wired_obuf* out, u32 sender, u64 now_ms, u64 ntp, rtcp_cc_log* l, usz n) {
  u8  b[4];
  usz blocks = rtcp_cc_blocks_len(l, n);
  usz len    = rtcp_put_fb_head(
      out, RTCP_FB(RTCP_PT_RTPFB, RTCP_FMT_CCFB), sender, 0, blocks);
  if (!len) {
    return 0;
  }
  out->len -= 4; /* no single media source: the first block starts here */
  for (usz i = 0; i < n; i++) {
    rtcp_cc_put_block(out, &l[i], now_ms);
  }
  be_put_be32(b, (u32)(ntp >> 16));
  wired_obuf_put(out, wired_span_of(b, sizeof b));
  return len;
}
