#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* Stream resets: RESET_STREAM (RFC 9000 19.4) and RESET_STREAM_AT
 * (draft-ietf-quic-reliable-stream-reset-11 4, 5; draft-ietf-quic-qmux-02
 * 9.2) in, and the reset we send. */

static int qxconn_rst_seen(const qxconn_strm* s) {
  return s->rx_wait || s->rx_reset;
}

/* Connection credit the final size still takes: none once a reset
 * charged it (qxconn_rst_note). */
static u64 qxconn_rst_fresh(const qxconn_strm* s, u64 fin) {
  return (fin - s->rx.highest) * (u64)!qxconn_rst_seen(s);
}

static int qxconn_rst_over(const qxconn* c, const qxconn_strm* s, u64 fin) {
  return fin > s->rx_max ||
         c->rx_data + qxconn_rst_fresh(s, fin) > c->rx_max_data;
}

/* RFC 9000 4.5: the final size may not change or fall below what came. */
static u64 qxconn_rst_err(const qxconn* c, qxconn_strm* s, u64 fin) {
  if (!finalsize_set(&s->rx, fin)) {
    return ERR_FINAL_SIZE_ERROR;
  }
  return qxconn_rst_over(c, s, fin) ? ERR_FLOW_CONTROL_ERROR : 0;
}

/* 5.2: nor may the error code -- a rule of reset_stream_at only; RFC 9000
 * alone has no such error. */
static int qxconn_code_changed(
    const qxconn* c, const qxconn_strm* s, const reset_stream_at_frame* f) {
  return c->ext.reset_stream_at && qxconn_rst_seen(s) &&
         s->rx_code != f->error_code;
}

static u64 qxconn_rsa_err(
    const qxconn* c, qxconn_strm* s, const reset_stream_at_frame* f) {
  if (qxconn_code_changed(c, s, f)) {
    return ERR_STREAM_STATE_ERROR;
  }
  return qxconn_rst_err(c, s, f->final_size);
}

static int qxconn_rsa_ready(const qxconn_strm* s) {
  return s->rx_wait && s->rx.highest >= s->rx_rel;
}

/* 9.2: the reset is signalled once Reliable Size bytes reached the
 * application. */
void qxconn_rsa_due(qxconn* c, qxconn_strm* s) {
  if (!qxconn_rsa_ready(s)) {
    return;
  }
  s->rx.highest = s->rx.final_size;
  s->rx_wait    = 0;
  s->rx_reset   = 1;
  c->ev->on_reset(c->ctx, s->id, s->rx_code);
}

/* The first reset fixes the code and Reliable Size; a later one may only
 * lower it (5.2: a raise is ignored). After a FIN nothing is signalled.
 * The final size holds connection credit from now on (RFC 9000 4.5); the
 * bytes still to come up to it are not charged again (qxconn_stream_rx.c).
 */
static void qxconn_rst_note(
    qxconn* c, qxconn_strm* s, const reset_stream_at_frame* f, int fin_seen) {
  if (qxconn_rst_seen(s)) {
    s->rx_rel = u64_min(s->rx_rel, f->reliable_size);
    return;
  }
  c->rx_data += f->final_size - s->rx.highest;
  s->rx_code  = f->error_code;
  s->rx_rel   = f->reliable_size;
  s->rx_wait  = (u8)!fin_seen;
  s->rx_reset = (u8)fin_seen;
}

static void qxconn_rst_in(qxconn_rx* r, const reset_stream_at_frame* f) {
  qxconn_strm* s = qxconn_strm_rx(r->c, f->stream_id, 0, r->type);
  int          fin_seen;
  u64          e;
  if (!s) {
    return;
  }
  fin_seen = s->rx.known;
  e        = qxconn_rsa_err(r->c, s, f);
  if (e) {
    qxconn_fail(r->c, e, r->type);
    return;
  }
  qxconn_rst_note(r->c, s, f, fin_seen);
  qxconn_rsa_due(r->c, s);
  qxconn_strm_gc(r->c, s);
}

/* RESET_STREAM is RESET_STREAM_AT with a Reliable Size of 0 (5). */
void qxconn_rx_reset(qxconn_rx* r) {
  reset_stream_frame    f = {0};
  reset_stream_at_frame a;
  if (!qxconn_took(r, reset_stream_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  a = (reset_stream_at_frame){f.stream_id, f.error_code, f.final_size, 0};
  qxconn_rst_in(r, &a);
}

/* Reliable Size above Final Size fails the decode: FRAME_ENCODING_ERROR
 * (4). */
void qxconn_rx_rsa(qxconn_rx* r) {
  reset_stream_at_frame f = {0};
  if (!qxconn_took(
          r, reset_stream_at_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  qxconn_rst_in(r, &f);
}

static usz qxconn_rs_enc(u8* b, usz cap, const reset_stream_at_frame* f) {
  reset_stream_frame rs = {f->stream_id, f->error_code, f->final_size};
  return reset_stream_encode(b, cap, &rs);
}

static usz (*const qxconn_rst_enc[2])(
    u8*, usz, const reset_stream_at_frame*) = {
    qxconn_rs_enc,
    reset_stream_at_encode,
};

/* 3: RESET_STREAM_AT only to a peer that advertised reset_stream_at. */
static int qxconn_use_rsa(const qxconn* c, u64 rel) {
  return c->peer.reset_stream_at && rel != 0;
}

/* Everything up to Reliable Size was already written, in order, on a
 * reliable transport (9.2), so nothing more is owed after the frame. */
usz qxconn_rsa_put(
    const qxconn* c, const qxconn_strm* s, u64 code, u64 rel, wired_mspan b) {
  reset_stream_at_frame f = {s->id, code, s->tx_off, u64_min(rel, s->tx_off)};
  return qxconn_rst_enc[qxconn_use_rsa(c, rel)](b.p, b.n, &f);
}
