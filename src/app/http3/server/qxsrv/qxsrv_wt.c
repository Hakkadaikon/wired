#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/rawquic/rawq.h"
#include "app/webtransport/wtwire/wtwire.h"

/* WebTransport-shaped stream ops over a QMux session
 * (draft-ietf-quic-qmux-02 4, 8.1). Reset and STOP_SENDING codes map as on
 * raw QUIC (rawq_reset_code_out), the binding moqrawio already uses; an
 * h3qx WebTransport session maps them into the WebTransport range
 * (draft-ietf-webtrans-http3-17 4.4) as srvrun does over QUIC. */

int qxsrv_wt_mine(wired_wt_session* s) { return s && qxsrv_owns(s, s->gen); }

int qxsrv_wt_owns(wired_wt_session* s) {
  return qxsrv_wt_mine(s) && s->state == WIRED_WT_ESTABLISHED;
}

static qxsrv_conn* qxsrv_wt_conn(wired_wt_session* s) {
  return qxsrv_conn_of(s, s->gen);
}

int qxsrv_wt_raw(wired_wt_session* s) {
  return qxsrv_wt_owns(s) && !qxsrv_routes_h3(qxsrv_wt_conn(s));
}

static u64 qxsrv_wt_code(const qxsrv_conn* c, u32 code) {
  return rawq_reset_code_out(!qxsrv_routes_h3(c), code);
}

/* A stream we opened on an h3qx session: it begins with our stream
 * signal header. */
static int qxsrv_wt_signed(const qxsrv_conn* c, u64 sid) {
  return qxsrv_routes_h3(c) && (sid & 1);
}

/* The Reliable Size: the signal header is delivered whole, so the peer
 * can still route the reset stream to its session
 * (draft-ietf-webtrans-http3-17 4.4). Raw sessions and the peer's own
 * streams (no header of ours) reset plainly. */
static u64 qxsrv_wt_rel(const qxsrv_conn* c, u64 sid) {
  u8 hdr[16];
  if (!qxsrv_wt_signed(c, sid)) {
    return 0;
  }
  return wired_wtwire_signal_put(
      hdr, sizeof hdr, !(sid & 2), c->sess.connect_stream_id);
}

/* RESET_STREAM_AT (0x24, draft-ietf-quic-reliable-stream-reset-11 4)
 * when a Reliable Size is due, RESET_STREAM otherwise (qxconn_reset). */
static int qxsrv_wt_reset_c(qxsrv_conn* c, u64 sid, u32 code) {
  wired_obuf o  = qxsrv_pt(c);
  int        ok = qxconn_reset(
      &c->qx, sid, qxsrv_wt_code(c, code), qxsrv_wt_rel(c, sid), &o);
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
  return p.n && qxsrv_send(qxsrv_wt_conn(s), sid, p, fin) ? 1 : -1;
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
  int         ok = qxconn_stop(&c->qx, sid, qxsrv_wt_code(c, code), &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

int qxsrv_wt_hold(wired_wt_session* s, u64 sid, int hold) {
  return qxconn_hold(&qxsrv_wt_conn(s)->qx, sid, hold) ? 1 : -1;
}

/* One prefixed datagram's staging: a record's payload bound (QXREC_MAX)
 * holds anything qxconn_send_dgram takes, quarter stream id included. */
static u8 qxsrv_wt_dgbuf[QXREC_MAX];

/* RFC 9297 2.1: over h3qx the payload rides behind varint(quarter stream
 * id); qxconn_send_dgram refuses what then overflows one record. */
static int qxsrv_wt_dgram_h3(qxsrv_conn* c, wired_span p, wired_obuf* o) {
  usz qn = wtwire_qsid_put(
      qxsrv_wt_dgbuf, sizeof qxsrv_wt_dgbuf, c->sess.connect_stream_id);
  if (p.n > sizeof qxsrv_wt_dgbuf - qn) {
    return 0;
  }
  bytes_memcpy(qxsrv_wt_dgbuf + qn, p.p, p.n);
  return qxconn_send_dgram(&c->qx, wired_span_of(qxsrv_wt_dgbuf, qn + p.n), o);
}

static int qxsrv_wt_dgram_c(qxsrv_conn* c, wired_span p, wired_obuf* o) {
  if (qxsrv_routes_h3(c)) {
    return qxsrv_wt_dgram_h3(c, p, o);
  }
  return qxconn_send_dgram(&c->qx, p, o);
}

int qxsrv_wt_dgram(wired_wt_session* s, wired_span p) {
  qxsrv_conn* c  = qxsrv_wt_conn(s);
  wired_obuf  o  = qxsrv_pt(c);
  int         ok = qxsrv_wt_dgram_c(c, p, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

/* h3qx: a WT_CLOSE_SESSION capsule carries the app's code, the
 * connection closes with H3_NO_ERROR (-17 6). */
int qxsrv_wt_close(wired_wt_session* s, u32 code, wired_span reason) {
  qxsrv_conn* c = qxsrv_wt_conn(s);
  if (qxsrv_routes_h3(c)) {
    return qxsrv_h3_wt_close(c, code, reason);
  }
  return qxsrv_close(c, code, reason);
}

int qxsrv_wt_inflight(wired_wt_session* s, u64 sid) {
  return qxsrv_stream_pending(qxsrv_wt_conn(s), sid);
}

u64 qxsrv_wt_unsent(wired_wt_session* s, u64 sid) {
  qxsrv_conn*       c = qxsrv_wt_conn(s);
  const qxsrv_view* v = qxsrv_wt_moving(c, sid);
  return (v ? v->len - v->off : 0) + (c->tx_total - c->tx_sent);
}

u64 qxsrv_wt_sent(wired_wt_session* s) { return qxsrv_wt_conn(s)->tx_sent; }
