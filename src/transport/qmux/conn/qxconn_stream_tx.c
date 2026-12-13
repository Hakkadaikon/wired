#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/qmux/conn/qxconn_impl.h"
#include "transport/qmux/rec/qxrec.h"
#include "transport/stream/data/stream/stream_id.h"

/* QMux stream opening, sending, RESET_STREAM and STOP_SENDING
 * (draft-ietf-quic-qmux-02 4, 4.1, 5.2; RFC 9000 3.5, 19.4, 19.5, 19.8). */

/* A STREAM frame header at most: type, 8-byte id, 8-byte offset and a
 * 2-byte Length (a frame never exceeds QXREC_MAX). */
#define QXCONN_STREAM_HDR 19
/* Data per STREAM frame: one QXREC_MAX record, which every peer accepts
 * (its max_record_size is at least 16382, 5.2). */
#define QXCONN_CHUNK (QXREC_MAX - QXCONN_STREAM_HDR)
/* RESET_STREAM_AT, RESET_STREAM or STOP_SENDING: a type and up to four
 * 8-byte varints. */
#define QXCONN_RST_MAX 40

/* The peer's streams (at most our initial_max_streams_*, RFC 9000 4.6)
 * keep their slots: ours take only the rest. */
static int qxconn_own_room(const qxconn* c) {
  return c->own_live < QXCONN_MAX_STREAMS - c->local.initial_max_streams_bidi -
                           c->local.initial_max_streams_uni;
}

static int qxconn_can_open(const qxconn* c, int uni) {
  return c->st == QXCONN_ST_OPEN && c->own_next[uni] < c->own_max[uni] &&
         qxconn_own_room(c);
}

i64 qxconn_open(qxconn* c, int bidi) {
  int          uni = !bidi;
  qxconn_strm* s;
  if (!qxconn_can_open(c, uni)) {
    return -1;
  }
  s = qxconn_strm_new(c, stream_id(c->is_server, uni, c->own_next[uni]));
  if (!s) {
    return -1;
  }
  c->own_next[uni]++;
  c->own_live++;
  return (i64)s->id;
}

/* Record Size written as a fixed 2-byte varint (RFC 9000 16): every
 * record here is at most QXREC_MAX = 16382 < 2^14 bytes. */
#define QXCONN_SIZE_LEN 2

wired_mspan qxconn_rec_room(wired_obuf* out) {
  if (!obuf_fits(out, QXCONN_SIZE_LEN)) {
    return wired_mspan_of(out->p, 0);
  }
  return wired_mspan_of(
      out->p + out->len + QXCONN_SIZE_LEN,
      out->cap - out->len - QXCONN_SIZE_LEN);
}

int qxconn_rec_seal(wired_obuf* out, usz n) {
  if (n == 0) {
    return 0;
  }
  be_put_be16(out->p + out->len, (u16)(0x4000 | n));
  out->len += QXCONN_SIZE_LEN + n;
  return 1;
}

/* One record holding one STREAM frame. */
static int qxconn_put_chunk(wired_obuf* out, const stream_frame* f) {
  wired_mspan m = qxconn_rec_room(out);
  return qxconn_rec_seal(out, frame_put_stream(m.p, m.n, f));
}

/* 4.1: in offset order, one frame per record; FIN rides the last. */
static int qxconn_put_data(
    const qxconn_strm* s, wired_span d, int fin, wired_obuf* out) {
  usz at = 0;
  do {
    usz          n = (usz)u64_min(d.n - at, QXCONN_CHUNK);
    stream_frame f = {
        s->id, s->tx_off + at, n, d.p + at, (u8)((fin != 0) & (at + n == d.n))};
    if (!qxconn_put_chunk(out, &f)) {
      return 0;
    }
    at += n;
  } while (at < d.n);
  return 1;
}

static int qxconn_tx_ok(const qxconn* c, const qxconn_strm* s) {
  return s && !s->tx_done && qxconn_can_write(c);
}

static int qxconn_credit_ok(const qxconn* c, const qxconn_strm* s, usz n) {
  return s->tx_off + n <= s->tx_max && c->tx_data + n <= c->tx_max_data;
}

int qxconn_writable(qxconn* c, u64 sid) {
  return qxconn_tx_ok(c, qxconn_strm_find(c, sid));
}

u64 qxconn_credit(qxconn* c, u64 sid) {
  qxconn_strm* s = qxconn_strm_find(c, sid);
  if (!qxconn_tx_ok(c, s)) {
    return 0;
  }
  return u64_min(s->tx_max - s->tx_off, c->tx_max_data - c->tx_data);
}

static int qxconn_nothing(wired_span d, int fin) { return d.n == 0 && !fin; }

/* All or nothing: a short out drops what was written. */
static int qxconn_send_now(
    qxconn* c, qxconn_strm* s, wired_span d, int fin, wired_obuf* out) {
  usz save = out->len;
  if (qxconn_nothing(d, fin)) {
    return 1;
  }
  if (!qxconn_put_data(s, d, fin, out)) {
    out->len = save;
    return 0;
  }
  s->tx_off += d.n;
  c->tx_data += d.n;
  s->tx_done = fin != 0;
  qxconn_strm_gc(c, s);
  return 1;
}

int qxconn_send(qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out) {
  qxconn_strm* s = qxconn_strm_find(c, sid);
  if (!qxconn_tx_ok(c, s)) {
    return 0;
  }
  if (!qxconn_credit_ok(c, s, data.n)) {
    qxconn_fc_blocked(c, s, data.n, out);
    return 0;
  }
  return qxconn_send_now(c, s, data, fin, out);
}

/* The final size is what was written (RFC 9000 19.4). */
static int qxconn_put_reset(
    qxconn* c, qxconn_strm* s, u64 code, u64 rel, wired_obuf* out) {
  u8         b[QXCONN_RST_MAX];
  wired_obuf f = obuf_of(b, sizeof b);
  f.len        = qxconn_rsa_put(c, s, code, rel, wired_mspan_of(b, sizeof b));
  if (!qxconn_put_rec(c, out, &f)) {
    return 0;
  }
  s->tx_done = 1;
  qxconn_strm_gc(c, s);
  return 1;
}

int qxconn_reset(
    qxconn* c, u64 sid, u64 code, u64 reliable_size, wired_obuf* out) {
  qxconn_strm* s = qxconn_strm_find(c, sid);
  if (!qxconn_tx_ok(c, s)) {
    return 0;
  }
  return qxconn_put_reset(c, s, code, reliable_size, out);
}

static int qxconn_rx_open(const qxconn* c, const qxconn_strm* s) {
  return s && !s->rx.known && c->st == QXCONN_ST_OPEN;
}

int qxconn_stop(qxconn* c, u64 sid, u64 code, wired_obuf* out) {
  u8                 b[QXCONN_RST_MAX];
  wired_obuf         f  = obuf_of(b, sizeof b);
  stop_sending_frame ss = {sid, code};
  if (!qxconn_rx_open(c, qxconn_strm_find(c, sid))) {
    return 0;
  }
  f.len = stop_sending_encode(b, sizeof b, &ss);
  return qxconn_put_rec(c, out, &f);
}

/* RFC 9000 3.5: STOP_SENDING is answered with RESET_STREAM carrying its
 * code, unless the application already finished or reset the stream in
 * on_stop. */
void qxconn_rx_stop(qxconn_rx* r) {
  stop_sending_frame f = {0};
  if (!qxconn_took(r, stop_sending_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  if (!qxconn_strm_rx(r->c, f.stream_id, 1, r->type)) {
    return;
  }
  r->c->ev->on_stop(r->c->ctx, f.stream_id, f.error_code);
  qxconn_reset(r->c, f.stream_id, f.error_code, 0, r->out);
}
