#include "app/webrtc/rtp/vp8pl.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* RFC 7741 4.2: bits of the first and of the extension octet. */
#define VP8PL_X 0x80
#define VP8PL_S 0x10
#define VP8PL_PID 0x07
#define VP8PL_I 0x80
#define VP8PL_L 0x40
#define VP8PL_TK 0x30

/* Octets of a key frame's header (RFC 6386 9.1). */
#define VP8PL_KEY_HDR 10
/* Octets of every frame's payload header (RFC 7741 4.3). */
#define VP8PL_HDR 3

/* Octet i of p, 0 past the end (the length check comes after). */
static u8 vp8pl_at(wired_span p, usz i) { return i < p.n ? p.p[i] : 0; }

/* Octets of the PictureID at i when the extension octet has I: 1, or 2
 * with its M bit. */
static usz vp8pl_pid_len(wired_span p, u8 ext) {
  return ext & VP8PL_I ? 1 + (usz)(vp8pl_at(p, 2) >> 7) : 0;
}

/* Descriptor octets, which may pass the end of p. */
static usz vp8pl_desc_len(wired_span p) {
  if (!(p.p[0] & VP8PL_X)) {
    return 1;
  }
  u8 ext = vp8pl_at(p, 1);
  return 2 + vp8pl_pid_len(p, ext) + ((ext & VP8PL_L) != 0) +
         ((ext & VP8PL_TK) != 0);
}

int vp8pl_desc_read(wired_span payload, vp8pl_desc* d) {
  if (payload.n == 0) {
    return 0;
  }
  d->start = (payload.p[0] & (VP8PL_S | VP8PL_PID)) == VP8PL_S;
  d->len   = vp8pl_desc_len(payload);
  return d->len < payload.n;
}

/* P = 0, then the start code 9d 01 2a (RFC 6386 9.1). */
int vp8pl_is_key(wired_span frame) {
  return frame.n >= VP8PL_KEY_HDR && !(frame.p[0] & 1) &&
         be_get_be32(frame.p + 2) << 8 == 0x9d012a00u;
}

/* RFC 6386 9.1: 14 bits each, low octet first, above them the scale. */
static u16 vp8pl_dim(const u8* b) { return (u16)((b[1] & 0x3f) << 8 | b[0]); }

static vp8pl_info vp8pl_info_of(wired_span v) {
  return vp8pl_is_key(v)
             ? (vp8pl_info){1, vp8pl_dim(v.p + 6), vp8pl_dim(v.p + 8)}
             : (vp8pl_info){0};
}

int vp8pl_look(wired_span payload, vp8pl_info* f) {
  vp8pl_desc d;
  if (!vp8pl_desc_read(payload, &d) || !d.start) {
    return 0;
  }
  *f = vp8pl_info_of(bytes_sub(payload, d.len, payload.n));
  return 1;
}

/* A payload header that can be: P = 1, or a real key frame. */
static int vp8pl_frame_ok(wired_span frame) {
  return frame.n >= VP8PL_HDR && ((frame.p[0] & 1) || vp8pl_is_key(frame));
}

void vp8pl_rx_init(vp8pl_rx* rx, wired_mspan buf) {
  *rx          = (vp8pl_rx){0};
  rx->buf      = buf;
  rx->need_key = 1;
}

/* The frame in hand and the references after it are gone. */
static void vp8pl_lose(vp8pl_rx* rx) {
  rx->open     = 0;
  rx->need_key = 1;
}

/* Begin a frame. One that is still open never got its last packet. */
static void vp8pl_begin(vp8pl_rx* rx, u32 ts) {
  if (rx->open) {
    vp8pl_lose(rx);
  }
  rx->open = 1;
  rx->n    = 0;
  rx->ts   = ts;
}

/* d fits the frame in hand: same timestamp, and room for n octets. */
static int vp8pl_joins(const vp8pl_rx* rx, u32 ts, usz n) {
  return rx->open && rx->ts == ts && n <= rx->buf.n - rx->n;
}

/* After frame f a key frame is (still) needed. */
static u8 vp8pl_keyless(const vp8pl_rx* rx, wired_span f, int key) {
  return !vp8pl_frame_ok(f) || (rx->need_key && !key);
}

/* The frame is whole: hand it on when it can be decoded. */
static void vp8pl_finish(vp8pl_rx* rx, const vp8pl_sink* s) {
  wired_span f   = wired_span_of(rx->buf.p, rx->n);
  int        key = vp8pl_is_key(f);
  rx->open       = 0;
  rx->need_key   = vp8pl_keyless(rx, f, key);
  if (!rx->need_key) {
    s->on_frame(s->ctx, f, rx->ts, key);
  }
}

static void vp8pl_append(
    vp8pl_rx* rx, const rtp_hdr* h, wired_span data, const vp8pl_sink* s) {
  if (!vp8pl_joins(rx, h->ts, data.n)) {
    vp8pl_lose(rx);
    return;
  }
  bytes_memcpy(rx->buf.p + rx->n, data.p, data.n);
  rx->n += data.n;
  if (h->marker) {
    vp8pl_finish(rx, s);
  }
}

static void vp8pl_payload(vp8pl_rx* rx, const rtp_hdr* h, const vp8pl_sink* s) {
  vp8pl_desc d;
  if (!vp8pl_desc_read(h->payload, &d)) {
    vp8pl_lose(rx);
    return;
  }
  if (d.start) {
    vp8pl_begin(rx, h->ts);
  }
  vp8pl_append(rx, h, bytes_sub(h->payload, d.len, h->payload.n), s);
}

void vp8pl_rx_push(
    vp8pl_rx* rx, const rtp_hdr* h, int gap, const vp8pl_sink* s) {
  if (gap) {
    vp8pl_lose(rx);
  }
  if (h->payload.n) { /* a padding-only packet probes the path */
    vp8pl_payload(rx, h, s);
  }
}

usz vp8pl_split(wired_span frame, usz* off, usz max, u16 pid, wired_obuf* out) {
  u8 s                 = (u8)((*off == 0) * VP8PL_S);
  u8 d[VP8PL_DESC_LEN] = {VP8PL_X | s, VP8PL_I, (u8)(0x80 | pid >> 8), (u8)pid};
  usz n                = (usz)u64_min(frame.n - *off, max - VP8PL_DESC_LEN);
  if (!n || !obuf_fits(out, VP8PL_DESC_LEN + n)) {
    return 0;
  }
  wired_obuf_put(out, wired_span_of(d, sizeof d));
  wired_obuf_put(out, bytes_sub(frame, *off, *off + n));
  *off += n;
  return VP8PL_DESC_LEN + n;
}
