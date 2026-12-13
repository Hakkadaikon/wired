#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* QMux stream receive: STREAM in offset order and RESET_STREAM
 * (draft-ietf-quic-qmux-02 4.1; RFC 9000 3.2, 4.5, 19.4, 19.8). */

int qxconn_took(qxconn_rx* r, usz n) {
  if (n == 0) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return 0;
  }
  r->off += n;
  return 1;
}

int qxconn_hold(qxconn* c, u64 sid, int hold) {
  qxconn_strm* s = qxconn_strm_find(c, sid);
  if (!s) {
    return 0;
  }
  s->held = hold != 0;
  return 1;
}

static int qxconn_fc_over(
    const qxconn* c, const qxconn_strm* s, const stream_frame* f) {
  return f->offset + f->length > s->rx_max ||
         c->rx_data + f->length > c->rx_max_data;
}

/* finalsize_data advances rx.highest: the bytes now received (RFC 9000
 * 4.5). */
static int qxconn_fin_bad(qxconn_strm* s, const stream_frame* f) {
  return !finalsize_data(&s->rx, f->offset, f->length) ||
         (f->fin && !finalsize_set(&s->rx, f->offset + f->length));
}

/* 4.1: each frame continues right where the previous one ended. */
static u64 qxconn_data_err(
    const qxconn* c, qxconn_strm* s, const stream_frame* f) {
  if (f->offset != s->rx.highest) {
    return ERR_PROTOCOL_VIOLATION;
  }
  if (qxconn_fc_over(c, s, f)) {
    return ERR_FLOW_CONTROL_ERROR;
  }
  return ERR_FINAL_SIZE_ERROR * (u64)qxconn_fin_bad(s, f); /* 0: none */
}

/* Checked but dropped: data after the peer's RESET_STREAM (RFC 9000 3.2),
 * and an empty frame once the final size is known, a duplicate (2.2). */
static int qxconn_drop(const qxconn_strm* s, const stream_frame* f) {
  return s->rx_reset || (s->rx.known && f->length == 0);
}

/* A dropped frame may still not pass or move the final size (4.5). */
static u64 qxconn_drop_err(
    const qxconn* c, qxconn_strm* s, const stream_frame* f) {
  (void)c;
  return ERR_FINAL_SIZE_ERROR * (u64)qxconn_fin_bad(s, f); /* 0: none */
}

static u64 (*const qxconn_rx_err[2])(
    const qxconn*, qxconn_strm*, const stream_frame*) = {
    qxconn_data_err,
    qxconn_drop_err,
};

/* Straight to the application: no reassembly buffer (4.1). */
static void qxconn_data(
    qxconn* c, qxconn_strm* s, const stream_frame* f, u64 type) {
  int drop = qxconn_drop(s, f);
  u64 e    = qxconn_rx_err[drop](c, s, f);
  if (e) {
    qxconn_fail(c, e, type);
    return;
  }
  if (drop) {
    return;
  }
  c->rx_data += f->length;
  c->ev->on_stream(c->ctx, s->id, wired_span_of(f->data, f->length), f->fin);
  qxconn_strm_gc(c, s);
}

void qxconn_rx_stream(qxconn_rx* r) {
  stream_frame f = {0};
  qxconn_strm* s;
  if (!qxconn_took(r, frame_get_stream(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  s = qxconn_strm_rx(r->c, f.stream_id, 0, r->type);
  if (s) {
    qxconn_data(r->c, s, &f, r->type);
  }
}

static int qxconn_rst_over(const qxconn* c, const qxconn_strm* s, u64 fin) {
  return fin > s->rx_max || c->rx_data + (fin - s->rx.highest) > c->rx_max_data;
}

/* RFC 9000 4.5: the final size may not change or fall below what came. */
static u64 qxconn_rst_err(const qxconn* c, qxconn_strm* s, u64 fin) {
  if (!finalsize_set(&s->rx, fin)) {
    return ERR_FINAL_SIZE_ERROR;
  }
  return qxconn_rst_over(c, s, fin) ? ERR_FLOW_CONTROL_ERROR : 0;
}

/* The final size counts against connection credit (RFC 9000 4.5); the
 * application hears of the reset once, and not after a FIN. */
static void qxconn_rst_in(
    qxconn* c, qxconn_strm* s, const reset_stream_frame* f, u64 type) {
  int was = s->rx.known;
  u64 e   = qxconn_rst_err(c, s, f->final_size);
  if (e) {
    qxconn_fail(c, e, type);
    return;
  }
  c->rx_data += f->final_size - s->rx.highest;
  s->rx.highest = f->final_size;
  s->rx_reset   = 1;
  if (!was) {
    c->ev->on_reset(c->ctx, s->id, f->error_code);
  }
  qxconn_strm_gc(c, s);
}

void qxconn_rx_reset(qxconn_rx* r) {
  reset_stream_frame f = {0};
  qxconn_strm*       s;
  if (!qxconn_took(r, reset_stream_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  s = qxconn_strm_rx(r->c, f.stream_id, 0, r->type);
  if (s) {
    qxconn_rst_in(r->c, s, &f, r->type);
  }
}
