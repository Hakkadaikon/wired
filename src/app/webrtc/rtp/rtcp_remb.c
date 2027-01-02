#include "app/webrtc/rtp/rtcp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"

/* goog-remb (draft-alvestrand-rmcat-remb-03 2.2): the FCI is "REMB", the
 * number of SSRCs in 8 bits, an exponent in 6 and a mantissa in 18, and the
 * SSRCs. */

#define RTCP_REMB 0x52454d42u

static int rtcp_is_remb(const rtcp_pkt* p, rtcp_fb* fb) {
  return rtcp_get_fb(p, RTCP_PT_PSFB, RTCP_FMT_AFB, fb) && fb->fci.n >= 8 &&
         be_get_be32(fb->fci.p) == RTCP_REMB;
}

int rtcp_get_remb(const rtcp_pkt* p, u64* bps) {
  rtcp_fb fb;
  u32     v, exp;
  u64     man;
  if (!rtcp_is_remb(p, &fb)) {
    return 0;
  }
  v    = be_get_be32(fb.fci.p + 4);
  exp  = v >> 18 & 63;
  man  = v & 0x3ffff;
  *bps = man << exp >> exp == man ? man << exp : (u64)-1;
  return 1;
}

static u32 rtcp_remb_word(u64 bps, usz n) {
  u32 exp = 0;
  while (bps >> exp > 0x3ffff) {
    exp++;
  }
  return (u32)n << 24 | exp << 18 | (u32)(bps >> exp);
}

static void rtcp_remb_put32(wired_obuf* out, u32 v) {
  u8 b[4];
  be_put_be32(b, v);
  wired_obuf_put(out, wired_span_of(b, sizeof b));
}

static void rtcp_remb_fci(wired_obuf* out, u64 bps, const u32* ssrc, usz n) {
  rtcp_remb_put32(out, RTCP_REMB);
  rtcp_remb_put32(out, rtcp_remb_word(bps, n));
  for (usz i = 0; i < n; i++) {
    rtcp_remb_put32(out, ssrc[i]);
  }
}

usz rtcp_put_remb(
    wired_obuf* out, u32 sender, u64 bps, const u32* ssrc, usz n) {
  u16 type = RTCP_FB(RTCP_PT_PSFB, RTCP_FMT_AFB);
  usz len  = n < 256 ? rtcp_put_fb_head(out, type, sender, 0, 8 + 4 * n) : 0;
  if (len) {
    rtcp_remb_fci(out, bps, ssrc, n);
  }
  return len;
}
