#include "app/webrtc/rtp/rtcp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"

/* Writing SR, RR, SDES and BYE (RFC 3550 6.4-6.6). */

static void rtcp_put32(wired_obuf* out, u32 v) {
  u8 b[4];
  be_put_be32(b, v);
  wired_obuf_put(out, wired_span_of(b, sizeof b));
}

/* The common header of an n-octet packet (n a multiple of 4); 0 when it
 * does not fit. The caller then writes exactly n - 4 octets. */
static usz rtcp_put_head(wired_obuf* out, u8 pt, usz count, usz n) {
  if (count > 31 || !obuf_fits(out, n)) {
    return 0;
  }
  rtcp_put32(
      out, 0x80000000u | (u32)count << 24 | (u32)pt << 16 | (u32)(n / 4 - 1));
  return n;
}

/* The cumulative loss as 24 signed bits, clamped (RFC 3550 A.3). */
static u32 rtcp_lost24(i32 lost) {
  i32 v = lost > 0x7fffff ? 0x7fffff : lost;
  return (u32)(v < -0x800000 ? -0x800000 : v) & 0xffffff;
}

static void rtcp_put_rbs(wired_obuf* out, const rtcp_rb* rb, usz n) {
  for (usz i = 0; i < n; i++) {
    rtcp_put32(out, rb[i].ssrc);
    rtcp_put32(out, (u32)rb[i].fraction << 24 | rtcp_lost24(rb[i].lost));
    rtcp_put32(out, rb[i].max_seq);
    rtcp_put32(out, rb[i].jitter);
    rtcp_put32(out, rb[i].lsr);
    rtcp_put32(out, rb[i].dlsr);
  }
}

usz rtcp_put_sr(wired_obuf* out, const rtcp_sr* sr, const rtcp_rb* rb, usz n) {
  usz len = rtcp_put_head(out, RTCP_PT_SR, n, 28 + 24 * n);
  if (!len) {
    return 0;
  }
  rtcp_put32(out, sr->ssrc);
  rtcp_put32(out, (u32)(sr->ntp >> 32));
  rtcp_put32(out, (u32)sr->ntp);
  rtcp_put32(out, sr->rtp_ts);
  rtcp_put32(out, sr->packets);
  rtcp_put32(out, sr->octets);
  rtcp_put_rbs(out, rb, n);
  return len;
}

usz rtcp_put_rr(wired_obuf* out, u32 ssrc, const rtcp_rb* rb, usz n) {
  usz len = rtcp_put_head(out, RTCP_PT_RR, n, 8 + 24 * n);
  if (len) {
    rtcp_put32(out, ssrc);
    rtcp_put_rbs(out, rb, n);
  }
  return len;
}

/* Octets of an item, 0 for an empty text. */
static usz rtcp_item_len(wired_span text) { return text.n ? 2 + text.n : 0; }

static void rtcp_put_item(wired_obuf* out, u8 type, wired_span text) {
  u8 b[2] = {type, (u8)text.n};
  if (text.n) {
    wired_obuf_put(out, wired_span_of(b, sizeof b));
    wired_obuf_put(out, text);
  }
}

usz rtcp_put_sdes(wired_obuf* out, u32 ssrc, wired_span cname, wired_span mid) {
  static const u8 zero[4] = {0};
  usz             items   = rtcp_item_len(cname) + rtcp_item_len(mid);
  usz             fill    = 4 - items % 4; /* at least one zero octet */
  if (u64_max(cname.n, mid.n) > 255 ||
      !rtcp_put_head(out, RTCP_PT_SDES, 1, 8 + items + fill)) {
    return 0;
  }
  rtcp_put32(out, ssrc);
  rtcp_put_item(out, RTCP_SDES_CNAME, cname);
  rtcp_put_item(out, RTCP_SDES_MID, mid);
  wired_obuf_put(out, wired_span_of(zero, fill));
  return 8 + items + fill;
}

usz rtcp_put_bye(wired_obuf* out, const u32* ssrc, usz n) {
  usz len = rtcp_put_head(out, RTCP_PT_BYE, n, 4 + 4 * n);
  for (usz i = 0; len && i < n; i++) {
    rtcp_put32(out, ssrc[i]);
  }
  return len;
}

usz rtcp_put_fb_head(
    wired_obuf* out, u16 pt_fmt, u32 sender, u32 media, usz fci) {
  usz len = rtcp_put_head(out, (u8)(pt_fmt >> 8), pt_fmt & 0xff, 12 + fci);
  if (len) {
    rtcp_put32(out, sender);
    rtcp_put32(out, media);
  }
  return len;
}
