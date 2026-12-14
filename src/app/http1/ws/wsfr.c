#include "app/http1/ws/wsfr.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* RFC 6455 5.2 base framing. Length forms by class: 0 = 7-bit, 1 = 16-bit
 * (126), 2 = 64-bit (127); each has its extended bytes and the smallest
 * length it may carry (the minimal form). */

static const u8  wsfr_ext_n[3] = {0, 2, 8};
static const u64 wsfr_min[3]   = {0, 126, 65536};

/* 0, 1, 2 (data) and 8, 9, 10 (control); the rest are reserved. */
static const u8 wsfr_op_ok[16] = {1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1};

static usz wsfr_cls(u8 l7) { return (usz)(l7 >= 126) + (usz)(l7 == 127); }

/* 5.5: a control frame is not fragmented and carries at most 125 bytes. */
static int wsfr_ctl_ok(u8 b0, u8 b1) {
  return (b0 & 0x80) && (b1 & 0x7f) <= WSFR_CTL_MAX;
}

static int wsfr_kind_ok(u8 b0, u8 b1) {
  return !(b0 & 0x08) || wsfr_ctl_ok(b0, b1);
}

/* No RSV bit (no extension is negotiated), a defined opcode, and the
 * control-frame limits. */
static int wsfr_b01_ok(u8 b0, u8 b1) {
  return !(b0 & 0x70) && wsfr_op_ok[b0 & 0x0f] && wsfr_kind_ok(b0, b1);
}

static usz wsfr_hdr_len(u8 b1) {
  return 2 + wsfr_ext_n[wsfr_cls(b1 & 0x7f)] + (usz)(b1 >> 7) * 4;
}

/* The payload length (big-endian extended bytes, else the 7 bits). */
static u64 wsfr_len(const u8* p, usz cls) {
  u64 v = (u64)(cls == 0) * (p[1] & 0x7f);
  for (usz i = 0; i < wsfr_ext_n[cls]; i++) {
    v = v << 8 | p[2 + i];
  }
  return v;
}

/* 5.2: the minimal form, and a 64-bit length's top bit 0. */
static int wsfr_len_ok(u64 len, usz cls) {
  return len >= wsfr_min[cls] && !(len >> 63);
}

static wsfr_res wsfr_fill(const u8* p, wsfr_hdr* h, u64 max_payload) {
  usz cls   = wsfr_cls(p[1] & 0x7f);
  usz key_n = (usz)4 * (p[1] >> 7);
  h->fin    = p[0] >> 7;
  h->opcode = p[0] & 0x0f;
  h->masked = p[1] >> 7;
  h->len    = wsfr_len(p, cls);
  h->hdr    = wsfr_hdr_len(p[1]);
  bytes_memcpy(h->key, p + (h->hdr - key_n), key_n);
  if (!wsfr_len_ok(h->len, cls)) {
    return WSFR_BAD;
  }
  return h->len > max_payload ? WSFR_TOOBIG : WSFR_OK;
}

static wsfr_res wsfr_whole(wired_span in, wsfr_hdr* h, u64 max_payload) {
  return in.n < wsfr_hdr_len(in.p[1]) ? WSFR_NEED
                                      : wsfr_fill(in.p, h, max_payload);
}

wsfr_res wsfr_parse(wired_span in, wsfr_hdr* h, u64 max_payload) {
  if (in.n < 2) {
    return WSFR_NEED;
  }
  return wsfr_b01_ok(in.p[0], in.p[1]) ? wsfr_whole(in, h, max_payload)
                                       : WSFR_BAD;
}

void wsfr_unmask(u8* p, usz n, const u8 key[4], u64 off) {
  for (usz i = 0; i < n; i++) {
    p[i] ^= key[(off + i) & 3];
  }
}

/* The 2-byte head and the minimal extended length of an n-byte payload. */
static usz wsfr_head(u8* b, u8 opcode, usz n) {
  usz cls = (usz)(n > 125) + (usz)(n > 65535);
  usz k   = wsfr_ext_n[cls];
  b[0]    = (u8)(0x80 | opcode);
  b[1]    = (u8)(cls == 0 ? n : 125 + cls);
  for (usz i = 0; i < k; i++) {
    b[2 + i] = (u8)((u64)n >> (8 * (k - 1 - i)));
  }
  return 2 + k;
}

usz wsfr_put(wired_obuf* out, u8 opcode, wired_span payload) {
  u8  b[WSFR_HDR_MAX];
  usz h = wsfr_head(b, opcode, payload.n);
  if (!obuf_fits(out, h + payload.n)) {
    return 0;
  }
  wired_obuf_put(out, wired_span_of(b, h));
  wired_obuf_put(out, payload);
  return h + payload.n;
}

usz wsfr_put_close(wired_obuf* out, u16 code) {
  u8 b[2];
  be_put_be16(b, code);
  return wsfr_put(out, WSFR_OP_CLOSE, wired_span_of(b, 2 * (usz)(code != 0)));
}

/* 7.4.1 defines 1000-1011 (1004-1006 never sent); IANA added 1012-1014;
 * 3000-4999 are for libraries, frameworks and applications (7.4.2). */
static int wsfr_registered(u16 code) { return code >= 1000 && code < 1015; }

int wsfr_close_code_ok(u16 code) {
  static const u8 defined[15] = {1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1};
  if (wsfr_registered(code)) {
    return defined[code - 1000];
  }
  return code >= 3000 && code <= 4999;
}
