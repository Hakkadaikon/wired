/* One video chunk (moqtScreenWire.ts, wire.md 5): seq u16 | idx u16 |
 * count u16 | flags u8 | timestampUs u32, on a key frame's first chunk width
 * u16 | height u16 | codec length u8 | codec, then the data. */
#include "common/bytes/text/text.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

#define CHATRTC_CHUNK_HDR 11
#define CHATRTC_CHUNK_KEY 0x01

static usz chatrtc_le14(const u8* p) {
  return (p[0] | (usz)p[1] << 8) & 0x3FFF;
}

usz chatrtc_vp8_width(wired_span f) { return chatrtc_le14(f.p + 6); }

usz chatrtc_vp8_height(wired_span f) { return chatrtc_le14(f.p + 8); }

/* The key chunk's part, from the frame's own header (RFC 6386 9.1). */
static usz chatrtc_chunk_dims(const chatrtc_frame* f, u8* b) {
  be_put_be16(b, (u16)chatrtc_vp8_width(f->data));
  be_put_be16(b + 2, (u16)chatrtc_vp8_height(f->data));
  bytes_memcpy(b + 4, "\3vp8", 4);
  return 8;
}

/* Chunk idx's header; its length. */
static usz chatrtc_chunk_hdr(const chatrtc_frame* f, usz idx, u8* b) {
  usz n = CHATRTC_CHUNK_HDR;
  be_put_be16(b, f->seq);
  be_put_be16(b + 2, (u16)idx);
  be_put_be16(b + 4, f->count);
  b[6] = f->key;         /* CHATRTC_CHUNK_KEY */
  be_put_be32(b + 7, 0); /* the frontend sends no timestamp either */
  if (f->key && idx == 0) {
    n += chatrtc_chunk_dims(f, b + n);
  }
  return n;
}

void chatrtc_chunk_put(const chatrtc_frame* f, usz idx, wired_obuf* o) {
  u8  b[CHATRTC_CHUNK_OBJ];
  usz n  = chatrtc_chunk_hdr(f, idx, b);
  usz at = idx * CHATRTC_CHUNK;
  usz to = (usz)u64_min(at + CHATRTC_CHUNK, f->data.n);
  bytes_memcpy(b + n, f->data.p + at, to - at);
  moqdata_obj_put(
      wired_mspan_of(o->p, o->cap), &o->len, 0, wired_span_of(b, n + to - at));
}

static int chatrtc_codec_ok(wired_span d, usz n) {
  return d.n >= n && wired_span_eq_cstr(wired_span_of(d.p + 5, n - 5), "vp8");
}

/* Takes the key chunk's part off d's front; 0 when cut off or not VP8. */
static int chatrtc_codec_take(wired_span* d) {
  usz n = d->n >= 5 ? 5 + (usz)d->p[4] : d->n + 5;
  if (!chatrtc_codec_ok(*d, n)) {
    return 0;
  }
  *d = bytes_sub(*d, n, d->n);
  return 1;
}

static int chatrtc_chunk_fits(const chatrtc_chunk* k) {
  return (k->idx < k->count) & (k->data.n != 0) &
         (k->data.n <= CHATRTC_VDN_MAX);
}

int chatrtc_chunk_take(wired_span p, chatrtc_chunk* k) {
  int ok = 1;
  if (p.n < CHATRTC_CHUNK_HDR) {
    return 0;
  }
  k->seq   = be_get_be16(p.p);
  k->idx   = be_get_be16(p.p + 2);
  k->count = be_get_be16(p.p + 4);
  k->start = (p.p[6] & CHATRTC_CHUNK_KEY) & (k->idx == 0);
  k->data  = bytes_sub(p, CHATRTC_CHUNK_HDR, p.n);
  if (k->start) {
    ok = chatrtc_codec_take(&k->data);
  }
  return ok & chatrtc_chunk_fits(k);
}
