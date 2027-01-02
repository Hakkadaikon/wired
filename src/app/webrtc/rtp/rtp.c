#include "app/webrtc/rtp/rtp.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* RFC 3550 5.1, 5.3.1 and Appendix A.1. Extension elements are in
 * rtp_ext.c. */

static int rtp_fixed_ok(wired_span pkt) {
  return pkt.n >= RTP_FIXED_HDR && pkt.p[0] >> 6 == 2;
}

/* Octets of the extension at off (0 when X is clear), which may pass the
 * end; an extension head outside the packet counts as too long. */
static usz rtp_ext_len(wired_span pkt, usz off) {
  if (!(pkt.p[0] & 0x10)) {
    return 0;
  }
  return off + 4 > pkt.n ? pkt.n : 4 + 4 * (usz)be_get_be16(pkt.p + off + 2);
}

usz rtp_hdr_len(wired_span pkt) {
  if (!rtp_fixed_ok(pkt)) {
    return 0;
  }
  usz n = RTP_FIXED_HDR + 4 * (usz)(pkt.p[0] & 0x0f);
  n += rtp_ext_len(pkt, n);
  return n <= pkt.n ? n : 0;
}

int rtp_is_rtcp(wired_span pkt) { return pkt.n >= 2 && pkt.p[1] >> 5 == 6; }

/* Padding octets at the end of pkt, 0 when P is clear; (usz)-1 when the
 * count is 0 or passes the n octets after the header. Without payload the
 * last octet is the header's, and no count is below 1 or above n = 0. */
static usz rtp_pad_len(wired_span pkt, usz n) {
  if (!(pkt.p[0] & 0x20)) {
    return 0;
  }
  usz pad = pkt.p[pkt.n - 1];
  return pad - 1 < n ? pad : (usz)-1;
}

static void rtp_read_ext(wired_span pkt, usz hdr, rtp_hdr* h) {
  usz off        = RTP_FIXED_HDR + 4 * (usz)(pkt.p[0] & 0x0f);
  h->ext_profile = 0;
  h->ext         = wired_span_of(0, 0);
  if (pkt.p[0] & 0x10) {
    h->ext_profile = be_get_be16(pkt.p + off);
    h->ext         = bytes_sub(pkt, off + 4, hdr);
  }
}

int rtp_parse(wired_span pkt, rtp_hdr* h) {
  usz hdr = rtp_hdr_len(pkt);
  usz pad = hdr ? rtp_pad_len(pkt, pkt.n - hdr) : (usz)-1;
  if (pad == (usz)-1) {
    return 0;
  }
  h->marker = pkt.p[1] >> 7;
  h->pt     = pkt.p[1] & 0x7f;
  h->seq    = be_get_be16(pkt.p + 2);
  h->ts     = be_get_be32(pkt.p + 4);
  h->ssrc   = be_get_be32(pkt.p + 8);
  rtp_read_ext(pkt, hdr, h);
  h->payload = bytes_sub(pkt, hdr, pkt.n - pad);
  return 1;
}

/* The extension with its head, zero-filled to 32 bits (RFC 8285 4.1.2). */
static void rtp_put_ext(const rtp_hdr* h, wired_obuf* out) {
  static const u8 zero[3] = {0};
  u8              b[4];
  if (!h->ext_profile) {
    return;
  }
  be_put_be16(b, h->ext_profile);
  be_put_be16(b + 2, (u16)((h->ext.n + 3) / 4));
  wired_obuf_put(out, wired_span_of(b, sizeof b));
  wired_obuf_put(out, h->ext);
  wired_obuf_put(out, wired_span_of(zero, (0 - h->ext.n) & 3));
}

static void rtp_put_fixed(const rtp_hdr* h, wired_obuf* out) {
  u8 b[RTP_FIXED_HDR];
  b[0] = (u8)(0x80 | (h->ext_profile != 0) << 4);
  b[1] = (u8)(h->marker << 7 | (h->pt & 0x7f));
  be_put_be16(b + 2, h->seq);
  be_put_be32(b + 4, h->ts);
  be_put_be32(b + 8, h->ssrc);
  wired_obuf_put(out, wired_span_of(b, sizeof b));
}

usz rtp_write(const rtp_hdr* h, wired_obuf* out) {
  usz ext = h->ext_profile ? 4 + (h->ext.n + 3) / 4 * 4 : 0;
  usz n   = RTP_FIXED_HDR + ext + h->payload.n;
  if (!obuf_fits(out, n)) {
    return 0;
  }
  rtp_put_fixed(h, out);
  rtp_put_ext(h, out);
  wired_obuf_put(out, h->payload);
  return n;
}
