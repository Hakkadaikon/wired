#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/rawquic/rawq.h"

/* WebTransport-shaped stream ops over a QMux session
 * (draft-ietf-quic-qmux-02 4, 8.1). Reset and STOP_SENDING codes map as on
 * raw QUIC (rawq_reset_code_out), the binding moqrawio already uses. */

int qxsrv_wt_mine(wired_wt_session* s) { return s && qxsrv_owns(s, s->gen); }

int qxsrv_wt_owns(wired_wt_session* s) {
  return qxsrv_wt_mine(s) && s->state == WIRED_WT_ESTABLISHED;
}

static qxsrv_conn* qxsrv_wt_conn(wired_wt_session* s) {
  return qxsrv_conn_of(s, s->gen);
}

static int qxsrv_wt_reset_c(qxsrv_conn* c, u64 sid, u32 code) {
  wired_obuf o = qxsrv_pt(c);
  int ok       = qxconn_reset(&c->qx, sid, rawq_reset_code_out(1, code), 0, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

/* The id once p is taken; a refusal past the room check is reported. */
static i64 qxsrv_wt_opened(qxsrv_conn* c, i64 sid, wired_span p, int fin) {
  return sid >= 0 && qxsrv_send(c, (u64)sid, p, fin) ? sid : -1;
}

/* Room is checked first, so a refusal burns no stream id; once open, the
 * send is held or staged whatever the credit (qxsrv_send_room). */
i64 qxsrv_wt_open(wired_wt_session* s, int bidi, wired_span p, int fin) {
  qxsrv_conn* c = qxsrv_wt_conn(s);
  i64         sid;
  if (!qxsrv_send_room(c, p.n)) {
    return -1;
  }
  sid = qxconn_open(&c->qx, bidi);
  return qxsrv_wt_opened(c, sid, p, fin);
}

int qxsrv_wt_send(wired_wt_session* s, u64 sid, wired_span p, int fin) {
  return qxsrv_send(qxsrv_wt_conn(s), sid, p, fin) ? 1 : -1;
}

int qxsrv_wt_reply(wired_wt_session* s, u64 sid, wired_span p, int fin) {
  return qxsrv_send(qxsrv_wt_conn(s), sid, p, fin);
}

static int qxsrv_wt_unmoved(const qxsrv_view* v, u64 sid) {
  return v->sid == sid && v->off < v->len;
}

/* sid's held view with bytes not yet moved into the ring, or 0. */
static qxsrv_view* qxsrv_wt_moving(qxsrv_conn* c, u64 sid) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (qxsrv_wt_unmoved(&c->views[i], sid)) {
      return &c->views[i];
    }
  }
  return 0;
}

/* RFC 9000 3.1: the FIN follows the stream's last byte, so a view still
 * moving carries it; otherwise an empty STREAM frame with FIN. */
static int qxsrv_wt_fin_c(qxsrv_conn* c, u64 sid) {
  qxsrv_view* v = qxsrv_wt_moving(c, sid);
  if (v) {
    v->fin = 1;
    return 1;
  }
  return qxsrv_copy(c, sid, wired_span_of(0, 0), 1);
}

int qxsrv_wt_fin(wired_wt_session* s, u64 sid) {
  return qxsrv_wt_fin_c(qxsrv_wt_conn(s), sid) ? 1 : -1;
}

int qxsrv_wt_reset(wired_wt_session* s, u64 sid, u32 code) {
  return qxsrv_wt_reset_c(qxsrv_wt_conn(s), sid, code);
}

int qxsrv_wt_stop(wired_wt_session* s, u64 sid, u32 code) {
  qxsrv_conn* c  = qxsrv_wt_conn(s);
  wired_obuf  o  = qxsrv_pt(c);
  int         ok = qxconn_stop(&c->qx, sid, rawq_reset_code_out(1, code), &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

int qxsrv_wt_hold(wired_wt_session* s, u64 sid, int hold) {
  return qxconn_hold(&qxsrv_wt_conn(s)->qx, sid, hold) ? 1 : -1;
}

int qxsrv_wt_dgram(wired_wt_session* s, wired_span p) {
  qxsrv_conn* c  = qxsrv_wt_conn(s);
  wired_obuf  o  = qxsrv_pt(c);
  int         ok = qxconn_send_dgram(&c->qx, p, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

int qxsrv_wt_close(wired_wt_session* s, u32 code, wired_span reason) {
  return qxsrv_close(qxsrv_wt_conn(s), code, reason);
}

int qxsrv_wt_inflight(wired_wt_session* s, u64 sid) {
  return qxsrv_stream_pending(qxsrv_wt_conn(s), sid);
}
