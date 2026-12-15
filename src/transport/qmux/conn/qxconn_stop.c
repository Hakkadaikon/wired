#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* QMux RESET_STREAM and STOP_SENDING, and the RESET_STREAM that answers
 * STOP_SENDING (RFC 9000 3.5, 19.4, 19.5). */

/* RESET_STREAM_AT, RESET_STREAM or STOP_SENDING: a type and up to four
 * 8-byte varints. */
#define QXCONN_RST_MAX 40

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

static int qxconn_stop_owed(const qxconn* c, const qxconn_strm* s) {
  return s->used && s->stop_due && qxconn_tx_ok(c, s);
}

/* RFC 9000 3.5: the answer carries the STOP_SENDING code; it stays owed
 * until out has room, unless the stream finished or reset meanwhile. */
static void qxconn_stop_answer(qxconn* c, qxconn_strm* s, wired_obuf* out) {
  if (qxconn_stop_owed(c, s)) {
    s->stop_due = !qxconn_put_reset(c, s, s->stop_code, 0, out);
  }
}

void qxconn_stop_flush(qxconn* c, wired_obuf* out) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    qxconn_stop_answer(c, &c->strm[i], out);
  }
}

/* RFC 9000 3.5: STOP_SENDING is answered with RESET_STREAM carrying its
 * code, unless the application already finished or reset the stream in
 * on_stop. */
void qxconn_rx_stop(qxconn_rx* r) {
  stop_sending_frame f = {0};
  qxconn_strm*       s;
  if (!qxconn_took(r, stop_sending_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  s = qxconn_strm_rx(r->c, f.stream_id, 1, r->type);
  if (!s) {
    return;
  }
  s->stop_due  = 1;
  s->stop_code = f.error_code;
  r->c->ev->on_stop(r->c->ctx, f.stream_id, f.error_code);
  qxconn_stop_answer(r->c, s, r->out);
}
