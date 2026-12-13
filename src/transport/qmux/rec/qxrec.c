#include "transport/qmux/rec/qxrec.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"

static int qxrec_max_ok(u64 own_max) {
  return own_max >= QXREC_DEFAULT_SIZE && own_max <= QXREC_MAX;
}

int qxrec_rx_init(qxrec_rx* r, u64 own_max) {
  int ok        = qxrec_max_ok(own_max);
  r->have       = 0;
  r->size       = 0;
  r->size_known = 0;
  r->limit      = own_max * (u64)ok;
  r->empty      = 0;
  return ok;
}

/* The Size is decoded: refuse it over the limit (draft-ietf-quic-qmux-02
 * 5.2) before buffering Frames; a Size of 0 completes an empty record. */
static int qxrec_size_done(qxrec_rx* r) {
  if (r->size > r->limit) {
    return 0;
  }
  r->size_known = r->size != 0;
  r->empty += !r->size_known;
  return 1;
}

/* Gather one Size byte; the varint's first byte gives its length. */
static int qxrec_size_byte(qxrec_rx* r, u8 b) {
  r->buf[r->have++] = b;
  if (varint_decode(r->buf, r->have, &r->size) == 0) {
    return 1;
  }
  r->have = 0;
  return qxrec_size_done(r);
}

/* Gather Frames bytes; hand the record to cb once Size bytes are in. */
static int qxrec_body(
    qxrec_rx* r, wired_span in, usz* off, qxrec_on_rec cb, void* ctx) {
  usz k = (usz)u64_min(r->size - r->have, in.n - *off);
  bytes_memcpy(r->buf + r->have, in.p + *off, k);
  r->have += k;
  *off += k;
  if (r->have < r->size) {
    return 1;
  }
  r->have       = 0;
  r->size_known = 0;
  return cb(ctx, wired_span_of(r->buf, (usz)r->size)) != 0;
}

static int qxrec_step(
    qxrec_rx* r, wired_span in, usz* off, qxrec_on_rec cb, void* ctx) {
  if (!r->size_known) {
    return qxrec_size_byte(r, in.p[(*off)++]);
  }
  return qxrec_body(r, in, off, cb, ctx);
}

int qxrec_feed(qxrec_rx* r, wired_span in, qxrec_on_rec cb, void* ctx) {
  usz off = 0;
  int ok  = 1;
  while (ok && off < in.n) {
    ok = qxrec_step(r, in, &off, cb, ctx);
  }
  return ok;
}

static int qxrec_put_ok(const wired_obuf* out, usz n, usz need, u64 peer_max) {
  return n != 0 && n <= peer_max && obuf_fits(out, need);
}

usz qxrec_put(wired_obuf* out, wired_span frames, u64 peer_max) {
  usz need = varint_len(frames.n) + frames.n;
  if (!qxrec_put_ok(out, frames.n, need, peer_max)) {
    return 0;
  }
  out->len += varint_encode(out->p + out->len, frames.n);
  bytes_memcpy(out->p + out->len, frames.p, frames.n);
  out->len += frames.n;
  return need;
}
