#include "app/webrtc/rtp/rtcp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* Feedback messages: generic NACK, PLI (RFC 4585 6), FIR (RFC 5104
 * 4.3.1). */

static int rtcp_fb_is(const rtcp_pkt* p, u8 pt, u8 fmt) {
  return p->pt == pt && p->count == fmt && p->body.n >= 8;
}

int rtcp_get_fb(const rtcp_pkt* p, u8 pt, u8 fmt, rtcp_fb* fb) {
  if (!rtcp_fb_is(p, pt, fmt)) {
    return 0;
  }
  fb->sender = be_get_be32(p->body.p);
  fb->media  = be_get_be32(p->body.p + 4);
  fb->fci    = bytes_sub(p->body, 8, p->body.n);
  return 1;
}

/* Number pos % 17 of PID, BLP pair pos / 17 is reported lost: 0 is the PID
 * itself, i the packet PID + i. */
static int rtcp_nack_has(const rtcp_fb* fb, u32 pos) {
  u32 pair = be_get_be32(fb->fci.p + 4 * (usz)(pos / 17));
  return pos % 17 == 0 || (pair >> (pos % 17 - 1) & 1);
}

int rtcp_nack_next(const rtcp_fb* fb, u32* pos, u16* seq) {
  for (usz end = fb->fci.n / 4 * 17; *pos < end; (*pos)++) {
    if (rtcp_nack_has(fb, *pos)) {
      *seq = (u16)(be_get_be16(fb->fci.p + 4 * (usz)(*pos / 17)) + *pos % 17);
      (*pos)++;
      return 1;
    }
  }
  return 0;
}

int rtcp_get_fir(const rtcp_fb* fb, usz i, rtcp_fir* fir) {
  if (fb->fci.n % 8 || i >= fb->fci.n / 8) {
    return 0;
  }
  fir->ssrc = be_get_be32(fb->fci.p + 8 * i);
  fir->seq  = fb->fci.p[8 * i + 4];
  return 1;
}

/* The PID, BLP pair for seq[*i] and every following number within 16 of
 * it; *i moves past them. */
static u32 rtcp_nack_pair(const u16* seq, usz n, usz* i) {
  u16 pid = seq[(*i)++];
  u32 blp = 0;
  for (; *i < n && (u16)(seq[*i] - pid - 1) < 16; (*i)++) {
    blp |= 1u << (u16)(seq[*i] - pid - 1);
  }
  return (u32)pid << 16 | blp;
}

static usz rtcp_nack_pairs(const u16* seq, usz n) {
  usz pairs = 0;
  for (usz i = 0; i < n; pairs++) {
    rtcp_nack_pair(seq, n, &i);
  }
  return pairs;
}

static void rtcp_put_pairs(wired_obuf* out, const u16* seq, usz n) {
  u8 b[4];
  for (usz i = 0; i < n;) {
    be_put_be32(b, rtcp_nack_pair(seq, n, &i));
    wired_obuf_put(out, wired_span_of(b, sizeof b));
  }
}

usz rtcp_put_nack(
    wired_obuf* out, u32 sender, u32 media, const u16* seq, usz n) {
  u16 type = RTCP_FB(RTCP_PT_RTPFB, RTCP_FMT_NACK);
  usz fci  = 4 * rtcp_nack_pairs(seq, n);
  if (!fci || !rtcp_put_fb_head(out, type, sender, media, fci)) {
    return 0;
  }
  rtcp_put_pairs(out, seq, n);
  return 12 + fci;
}

usz rtcp_put_pli(wired_obuf* out, u32 sender, u32 media) {
  return rtcp_put_fb_head(
      out, RTCP_FB(RTCP_PT_PSFB, RTCP_FMT_PLI), sender, media, 0);
}
