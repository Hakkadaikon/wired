#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Closing QMux over WebSocket (draft-lcurley-qmux-websocket-01 6): the
 * Close frame and its code once qxconn closes, and the peer's Close that
 * ends the drain (RFC 6455 7.1.1). */

/* No transport parameters within the first-frame timeout. */
static int qxsrv_ws_tp_late(const qxsrv_conn* c) {
  const qxconn* x = &c->qx;
  return c->pending && x->tp_timeout_ms &&
         c->now_ms - x->start_ms >= x->tp_timeout_ms;
}

/* draft-lcurley-qmux-websocket-01 7: the first-frame timeout and the
 * QX_PING limit are policy, not protocol, violations. */
static int qxsrv_ws_policy(const qxsrv_conn* c) {
  return qxsrv_ws_tp_late(c) || c->qx.mon.ping.count > QXMON_PING_PER_10S;
}

static const u16 qxsrv_ws_fail_code[2] = {1002, 1008};

/* RFC 6455 7.4.1: 1001 going away (shutdown), 1008 for a policy error,
 * 1002 for another QMux error, else 1000. */
static u16 qxsrv_ws_code(const qxsrv* q, const qxsrv_conn* c) {
  if (q->shut_ms) {
    return 1001;
  }
  if (!c->qx.failed) {
    return 1000;
  }
  return qxsrv_ws_fail_code[qxsrv_ws_policy(c)];
}

/* Room for the 4-byte Close frame and its TLS record. */
#define QXSRV_WS_CLOSE_ROOM 8

static int qxsrv_ws_close(const qxsrv* q, qxsrv_conn* c) {
  u8         b[QXSRV_WS_CLOSE_ROOM];
  wired_obuf o = obuf_of(b, sizeof b);
  if (qxsrv_op_room(c) < sizeof b) {
    return 0;
  }
  wsconn_close(&c->wsc, qxsrv_ws_code(q, c), &o);
  qxsrv_seal(c, &o);
  return 1;
}

/* Our Close: started here, or a due one (the echo, the failure Close)
 * written as the ring allows. */
int qxsrv_ws_bye(const qxsrv* q, qxsrv_conn* c) {
  if (!c->ws) {
    return 1;
  }
  if (!c->wsc.closed) {
    return qxsrv_ws_close(q, c);
  }
  qxsrv_ws_flush(c);
  return !c->wsc.echo_due;
}

int qxsrv_ws_peer(const qxsrv_conn* c) { return c->ws && c->wsc.peer; }
