#include "common/bytes/text/utf8.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* Connection termination (draft-ietf-quic-qmux-02 7.1-7.4; RFC 9000 10.1,
 * 19.19). */

static int qxconn_put_close(
    const qxconn* c, wired_obuf* out, const conn_close_frame* f) {
  u8         b[QXCONN_CTRL_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  o.len        = frame_put_conn_close(b, sizeof b, f);
  return qxconn_put_rec(c, out, &o);
}

void qxconn_end(qxconn* c, int st, int cause, u64 code, wired_span reason) {
  c->st = st;
  c->ev->on_close(c->ctx, cause, code, reason);
}

/* 0x1c with the error and the frame type that caused it (RFC 9000 19.19). */
void qxconn_error_close(qxconn* c, wired_obuf* out) {
  conn_close_frame f = {0, c->err, c->err_type, 0, 0};
  qxconn_put_close(c, out, &f);
  qxconn_end(
      c, QXCONN_ST_CLOSING, QXCONN_CAUSE_ERROR, c->err, wired_span_of(0, 0));
}

int qxconn_close(qxconn* c, u64 app_code, wired_span reason, wired_obuf* out) {
  conn_close_frame f;
  reason.n = utf8_truncate_len(reason, QXCONN_REASON_MAX); /* RFC 9000 19.19 */
  f        = (conn_close_frame){1, app_code, 0, reason.n, reason.p};
  if (c->st >= QXCONN_ST_CLOSING || !qxconn_put_close(c, out, &f)) {
    return 0;
  }
  qxconn_end(c, QXCONN_ST_CLOSING, QXCONN_CAUSE_LOCAL, app_code, reason);
  return 1;
}

/* 7.3: answer a peer close with a single CONNECTION_CLOSE (NO_ERROR). */
void qxconn_rx_close(qxconn_rx* r) {
  conn_close_frame f   = {0};
  conn_close_frame ack = {0};
  usz n = frame_get_conn_close(r->rec.p + r->off, r->rec.n - r->off, &f);
  if (n == 0) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return;
  }
  r->off += n;
  qxconn_put_close(r->c, r->out, &ack);
  qxconn_end(
      r->c, QXCONN_ST_CLOSING, QXCONN_CAUSE_PEER_CLOSE, f.error_code,
      wired_span_of(f.reason, (usz)f.reason_len));
}

/* 7.4: no output; a connection already closing just finishes. */
void qxconn_abort(qxconn* c, int cause) {
  if (c->st >= QXCONN_ST_CLOSING) {
    c->st = QXCONN_ST_CLOSED;
    return;
  }
  qxconn_end(c, QXCONN_ST_CLOSED, cause, 0, wired_span_of(0, 0));
}

void qxconn_error(qxconn* c, u64 err, wired_obuf* out) {
  if (c->st >= QXCONN_ST_CLOSING) {
    return;
  }
  qxconn_fail(c, err, 0);
  qxconn_error_close(c, out);
}

/* 4.2: the peer's QX_TRANSPORT_PARAMETERS are overdue. */
static int qxconn_tp_due(const qxconn* c, u64 now) {
  return c->tp_timeout_ms && now - c->start_ms >= c->tp_timeout_ms;
}

static void qxconn_tick_tp(qxconn* c, wired_obuf* out, u64 now) {
  if (!qxconn_tp_due(c, now)) {
    return;
  }
  qxconn_fail(c, ERR_PROTOCOL_VIOLATION, 0);
  qxconn_error_close(c, out);
}

static int qxconn_idle_due(const qxconn* c, u64 now) {
  return c->idle_ms && now - c->last_ms > c->idle_ms;
}

/* 7.2: the idle timeout closes without sending any frame, once idle for
 * longer than the timeout (RFC 9000 10.1). */
static void qxconn_tick_idle(qxconn* c, wired_obuf* out, u64 now) {
  if (qxconn_idle_due(c, now)) {
    qxconn_end(c, QXCONN_ST_CLOSED, QXCONN_CAUSE_IDLE, 0, wired_span_of(0, 0));
  }
  qxconn_flush_ping(c, out); /* an answer that did not fit before */
  qxconn_stop_flush(c, out);
  qxconn_fc_flush(c, out); /* a released hold's credit; nothing once closed */
}

/* CLOSING waits for the driver (drain timer, peer shutdown) to abort. */
static void qxconn_tick_none(qxconn* c, wired_obuf* out, u64 now) {
  (void)c, (void)out, (void)now;
}

static void (*const qxconn_tick_by[])(qxconn*, wired_obuf*, u64) = {
    [QXCONN_ST_WAIT_TP] = qxconn_tick_tp,
    [QXCONN_ST_OPEN]    = qxconn_tick_idle,
    [QXCONN_ST_CLOSING] = qxconn_tick_none,
    [QXCONN_ST_CLOSED]  = qxconn_tick_none,
};

int qxconn_tick(qxconn* c, wired_obuf* out, u64 now_ms) {
  qxconn_tick_by[c->st](c, out, now_ms);
  return c->st < QXCONN_ST_CLOSING;
}
