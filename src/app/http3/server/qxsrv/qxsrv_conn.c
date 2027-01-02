#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* QMux over TLS over TCP (draft-ietf-quic-qmux-02 3, 4.2, 7.1, 12.2): the
 * socket feeds tlss, tlss qxrec, qxrec qxconn; qxconn's records are sealed
 * into TLS records in the slot's ring and the ring is written out. */

/* 4.2: QMux starts with our QX_TRANSPORT_PARAMETERS, before any received
 * record reaches qxconn; over WebSocket PADDING may precede the peer's. */
void qxsrv_qmux_launch(
    qxsrv* q, qxsrv_conn* c, const qxtp* tp, const qxconn_ev* ev) {
  wired_obuf o;
  c->phase = QXSRV_QMUX;
  q->gen += 1 + (q->gen == 0xffffffffu); /* 0 never names a session */
  c->sess.gen = q->gen;
  c->gone     = !qxrec_rx_init(&c->rec, QXREC_MAX);
  /* the first-frame timer runs from accept, bounding the handshake too */
  qxconn_init(&c->qx, 1, tp, ev, c, c->accepted_ms, q->tp_timeout_ms);
  if (c->ws) {
    qxconn_set_ws(&c->qx);
  }
  o = qxsrv_ctl(c);
  qxconn_start(&c->qx, &o);
  qxsrv_ctl_end(c, &o);
}

void qxsrv_qmux_begin(qxsrv* q, qxsrv_conn* c) {
  qxsrv_qmux_launch(q, c, &q->local, q->ev);
}

/* QMux for h3qx-02 (HTTP/3) or a moqt-NNqx ALPN. */
static int qxsrv_route_qx(qxsrv* q, qxsrv_conn* c) {
  if (qxsrv_routes_h3(c)) {
    qxsrv_h3_begin(q, c);
    return 1;
  }
  if (qxsrv_routes_qmux(c)) {
    qxsrv_qmux_begin(q, c);
    return 1;
  }
  return 0;
}

/* As soon as TLS can send (right after the server Finished, as 0.5-RTT
 * data): QMux for an h3qx-02 or moqt-NNqx ALPN, the WebSocket upgrade
 * for http/1.1 when served, else the connection ends (8.1). */
static void qxsrv_route(qxsrv* q, qxsrv_conn* c) {
  if (qxsrv_route_qx(q, c)) {
    return;
  }
  if (qxsrv_routes_ws(q, c)) {
    qxsrv_ws_begin(c);
    return;
  }
  c->gone = 1;
}

int qxsrv_on_rec(void* ctx, wired_span frames) {
  qxsrv_conn* c = ctx;
  wired_obuf  o = qxsrv_ctl(c);
  int         r = qxconn_on_record(&c->qx, frames, &o, c->now_ms);
  qxsrv_ctl_end(c, &o);
  return r;
}

void qxsrv_error(qxsrv_conn* c, u64 err) {
  wired_obuf o = qxsrv_ctl(c);
  qxconn_error(&c->qx, err, &o);
  qxsrv_ctl_end(c, &o);
}

/* 12.2: Size-0 records never reach qxconn; they count as small records on
 * its monitor here, and a trip closes with PROTOCOL_VIOLATION. */
void qxsrv_empties(qxsrv_conn* c, u64 n) {
  int ok = 1;
  for (u64 i = 0; i < n; i++) {
    ok &= qxmon_record(&c->qx.mon, 0, c->now_ms);
  }
  if (!ok) {
    qxsrv_error(c, ERR_PROTOCOL_VIOLATION);
  }
}

/* Received records reach qxconn only once the client Finished is
 * verified (tlss opens no application data before it either). */
static int qxsrv_feeds(const qxsrv_conn* c) {
  return c->phase == QXSRV_QMUX && c->tls.state >= TLSS_OPEN;
}

/* Records from TLS application data. A Size above our max_record_size
 * is FRAME_ENCODING_ERROR (3.2; a no-op once qxconn is closing). */
static void qxsrv_recs(qxsrv_conn* c, wired_span app) {
  u64 e0 = c->rec.empty;
  int ok;
  if (c->ws) {
    qxsrv_ws_app(c, app);
    return;
  }
  ok = qxrec_feed(&c->rec, app, qxsrv_on_rec, c);
  qxsrv_empties(c, c->rec.empty - e0);
  if (!ok) {
    qxsrv_error(c, ERR_FRAME_ENCODING_ERROR);
  }
}

/* Over WebSocket the drain reads frames for the peer's Close (RFC 6455
 * 7.1.1); wsconn drops their messages. */
static int qxsrv_ws_drains(const qxsrv_conn* c) {
  return c->phase == QXSRV_DRAIN && c->ws;
}

static int qxsrv_takes(const qxsrv_conn* c) {
  return qxsrv_feeds(c) || qxsrv_ws_drains(c);
}

/* An http/1.1 request: 1 when the phase took app. */
static int qxsrv_app_h11(qxsrv* q, qxsrv_conn* c, wired_span app) {
  if (c->phase == QXSRV_WS_HEAD) {
    qxsrv_ws_head(q, c, app);
    return 1;
  }
  if (c->phase == QXSRV_POST) {
    qxsrv_post_app(q, c, app);
    return 1;
  }
  return 0;
}

/* TLS application data: the HTTP/1.1 request head, a POST's body, or QMux
 * input once TLS is open; while draining it is discarded unprocessed (7.2). */
static void qxsrv_app(qxsrv* q, qxsrv_conn* c, wired_span app) {
  if (qxsrv_app_h11(q, c, app)) {
    return;
  }
  if (qxsrv_takes(c)) {
    qxsrv_recs(c, app);
  }
}

static int qxsrv_reading(int st) {
  return st == TLSS_HANDSHAKE || st == TLSS_OPEN;
}

static int qxsrv_take(qxsrv* q, qxsrv_conn* c, usz n) {
  wired_obuf out = qxsrv_tx_room(c);
  wired_obuf app = obuf_of(c->rx, sizeof c->rx);
  int        st  = tlss_take(&c->tls, n, &out, &app);
  c->tx_total += out.len;
  if (c->phase == QXSRV_TLS && tlss_can_send(&c->tls)) {
    qxsrv_route(q, c);
  }
  qxsrv_app(q, c, wired_span_of(app.p, app.len));
  return qxsrv_reading(st);
}

/* Reading stops without ring room for what a TLS record can cause, once
 * the TLS read side is done, or once the slot is gone. */
static int qxsrv_can_read(const qxsrv_conn* c, wired_mspan r) {
  return r.n && !c->gone && qxsrv_tx_free(c) >= QXSRV_RX_RESV;
}

/* EOF, a reset or any error but EAGAIN ends the connection. */
static int qxsrv_read_tls(qxsrv* q, qxsrv_conn* c) {
  wired_mspan r = tlss_room(&c->tls);
  i64         n;
  if (!qxsrv_can_read(c, r)) {
    return 0;
  }
  n = tcpc_recv(c->fd, r);
  if (n <= 0) {
    c->gone = n != -WIRED_EAGAIN;
    return 0;
  }
  return qxsrv_take(q, c, (usz)n);
}

static int qxsrv_read_one(qxsrv* q, qxsrv_conn* c) {
  return c->phase == QXSRV_PROXY ? qxsrv_proxy_read(c) : qxsrv_read_tls(q, c);
}

/* Reads per step (a record takes two: header, body), so a fast peer
 * cannot hold the step. */
#define QXSRV_RX_BURST 32

static void qxsrv_read(qxsrv* q, qxsrv_conn* c) {
  for (int i = 0; i < QXSRV_RX_BURST && qxsrv_read_one(q, c); i++) {
    /* each read takes at most one record part */
  }
}

/* Every step, not only when a timer is due: a released hold's credit
 * goes out only on a record or a tick (qxconn_tick). */
static void qxsrv_tick(qxsrv_conn* c) {
  wired_obuf o;
  if (c->phase != QXSRV_QMUX) {
    return;
  }
  o = qxsrv_ctl(c);
  qxconn_tick(&c->qx, &o, c->now_ms);
  qxsrv_ctl_end(c, &o);
  qxsrv_views(c);
  qxsrv_h3_tick(c);
}

void qxsrv_conn_step(qxsrv* q, qxsrv_conn* c, u64 now_ms) {
  c->now_ms = now_ms;
  if (qxsrv_flagged(q, c->rev)) {
    qxsrv_read(q, c);
  }
  qxsrv_tick(c);
  qxsrv_settle(q, c);
  qxsrv_flush(c);
  qxsrv_reap(q, c);
}
