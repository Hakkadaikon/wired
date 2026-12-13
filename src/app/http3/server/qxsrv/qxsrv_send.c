#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Stream sends over a QMux slot (draft-ietf-quic-qmux-02 4.1): copied up
 * to QXSRV_OP_MAX, larger payloads held as views and moved each step. */

static int qxsrv_view_live(const qxsrv_conn* c, const qxsrv_view* v) {
  return v->off < v->len || c->tx_sent < v->end;
}

static int qxsrv_view_is(const qxsrv_conn* c, const qxsrv_view* v, u64 sid) {
  return v->sid == sid && qxsrv_view_live(c, v);
}

int qxsrv_stream_pending(const qxsrv_conn* c, u64 sid) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (qxsrv_view_is(c, &c->views[i], sid)) {
      return 1;
    }
  }
  return 0;
}

static usz qxsrv_view_free(const qxsrv_conn* c) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (!qxsrv_view_live(c, &c->views[i])) {
      return i;
    }
  }
  return QXCONN_MAX_STREAMS;
}

/* All or nothing; a refusal for credit may still write DATA_BLOCKED. */
static int qxsrv_copy(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  wired_obuf o  = qxsrv_pt(c);
  int        ok = qxconn_send(&c->qx, sid, d, fin, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

/* A free view slot and a writable stream (an empty send checks it). */
static int qxsrv_hold_ok(qxsrv_conn* c, usz i, u64 sid) {
  return i < QXCONN_MAX_STREAMS && qxsrv_copy(c, sid, wired_span_of(0, 0), 0);
}

static int qxsrv_hold(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  usz i = qxsrv_view_free(c);
  if (!qxsrv_hold_ok(c, i, sid)) {
    return 0;
  }
  c->views[i] = (qxsrv_view){.ptr = d.p, .len = d.n, .sid = sid, .fin = fin};
  return 1;
}

static int qxsrv_busy(const qxsrv_conn* c, u64 sid) {
  return c->phase != QXSRV_QMUX || qxsrv_stream_pending(c, sid);
}

int qxsrv_send(qxsrv_conn* c, u64 sid, wired_span data, int fin) {
  if (qxsrv_busy(c, sid)) {
    return 0;
  }
  return data.n > QXSRV_OP_MAX ? qxsrv_hold(c, sid, data, fin)
                               : qxsrv_copy(c, sid, data, fin);
}

/* Staging room for payload: a STREAM header and Size (21 B) per QXREC_MAX
 * record is under 1/256, plus one. */
static usz qxsrv_payload_room(usz room) {
  usz hdr = room / 256 + 64;
  return room > hdr ? room - hdr : 0;
}

/* One move: the view's rest, within the step's budget, the send credit
 * and the staging room. */
static usz qxsrv_chunk(
    qxsrv_conn* c, const qxsrv_view* v, usz budget, usz room) {
  u64 n = u64_min(v->len - v->off, budget);
  n     = u64_min(n, qxconn_credit(&c->qx, v->sid));
  return (usz)u64_min(n, qxsrv_payload_room(room));
}

static int qxsrv_view_fin(const qxsrv_view* v, usz n) {
  return v->fin && v->off + n == v->len;
}

static usz qxsrv_view_moved(qxsrv_conn* c, qxsrv_view* v, usz n) {
  v->off += n;
  v->end = c->tx_total; /* counts once off == len */
  return n;
}

/* RFC 9000 3.5: a stream reset (by us, or for the peer's STOP_SENDING)
 * takes no more data: the view ends after what was already queued. */
static usz qxsrv_view_end(qxsrv_conn* c, qxsrv_view* v) {
  v->off = v->len;
  v->end = c->tx_total;
  return 0;
}

static usz qxsrv_view_push(qxsrv_conn* c, qxsrv_view* v, usz budget) {
  wired_obuf o = qxsrv_pt(c);
  usz        n;
  int        ok;
  n  = qxsrv_chunk(c, v, budget, o.cap);
  ok = qxconn_send(
      &c->qx, v->sid, wired_span_of(v->ptr + v->off, n), qxsrv_view_fin(v, n),
      &o);
  qxsrv_pt_end(c, &o);
  return ok ? qxsrv_view_moved(c, v, n) : 0;
}

static usz qxsrv_view_move(qxsrv_conn* c, qxsrv_view* v, usz budget) {
  if (v->off >= v->len) {
    return 0;
  }
  if (!qxconn_writable(&c->qx, v->sid)) {
    return qxsrv_view_end(c, v);
  }
  return qxsrv_view_push(c, v, budget);
}

/* Up to QXSRV_OP_MAX bytes of held views per step, in slot order. */
void qxsrv_views(qxsrv_conn* c) {
  usz budget = QXSRV_OP_MAX;
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    budget -= qxsrv_view_move(c, &c->views[i], budget);
  }
}
