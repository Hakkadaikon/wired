#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* The stream send entry (draft-ietf-quic-qmux-02 4.1, RFC 9000 4.1): a
 * copied payload goes into the ring when the stream's credit and the ring
 * take it whole, else into the slot's stage, drained in credit-limited
 * chunks like a held view. */

static int qxsrv_staged(const qxsrv_conn* c, const qxsrv_view* v) {
  return v->ptr == c->stage && qxsrv_view_live(c, v);
}

static int qxsrv_stage_free(const qxsrv_conn* c) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (qxsrv_staged(c, &c->views[i])) {
      return 0;
    }
  }
  return 1;
}

/* An empty send is never staged: a 0-length view is never moved, so its
 * FIN would be lost; it is refused (busy) until the ring has room. */
static int qxsrv_stage(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  if (d.n == 0 || !qxsrv_stage_free(c)) {
    return 0;
  }
  bytes_memcpy(c->stage, d.p, d.n);
  return qxsrv_hold(c, sid, wired_span_of(c->stage, d.n), fin);
}

static int qxsrv_copy_fits(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  return d.n <= qxconn_credit(&c->qx, sid) && qxsrv_copy(c, sid, d, fin);
}

static int qxsrv_place(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  if (d.n > QXSRV_OP_MAX) {
    return qxsrv_hold(c, sid, d, fin);
  }
  return qxsrv_copy_fits(c, sid, d, fin) || qxsrv_stage(c, sid, d, fin);
}

static int qxsrv_busy(const qxsrv_conn* c, u64 sid) {
  return c->phase != QXSRV_QMUX || qxsrv_stream_pending(c, sid);
}

int qxsrv_send(qxsrv_conn* c, u64 sid, wired_span data, int fin) {
  if (qxsrv_busy(c, sid)) {
    return 0;
  }
  return qxsrv_place(c, sid, data, fin);
}

/* Plaintext an empty STREAM frame with FIN takes: 2 B record Size, 1 B
 * type, 8 B stream id, 8 B offset, 8 B length (varints at their maximum),
 * rounded up. */
#define QXSRV_FIN_ROOM 32

/* A fresh stream takes any payload a view slot and (for a copy) the stage
 * can hold, whatever the credit and ring room; an empty one (written now,
 * never staged) needs ring room for its FIN. */
static int qxsrv_hold_room(const qxsrv_conn* c, usz n) {
  return n == 0 ? qxsrv_fit(qxsrv_tx_free(c)) >= QXSRV_FIN_ROOM
                : n > QXSRV_OP_MAX || qxsrv_stage_free(c);
}

int qxsrv_send_room(const qxsrv_conn* c, usz n) {
  return c->phase == QXSRV_QMUX && qxsrv_view_free(c) < QXCONN_MAX_STREAMS &&
         qxsrv_hold_room(c, n);
}
