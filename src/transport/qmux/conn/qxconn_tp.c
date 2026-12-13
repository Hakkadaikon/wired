#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"
#include "common/diag/error/error.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* Peer QX_TRANSPORT_PARAMETERS (draft-ietf-quic-qmux-02 4.2, 7.1). */

/* RFC 9000 10.1: the smaller non-zero value; 0 when both are 0. */
static u64 qxconn_idle_of(u64 a, u64 b) {
  if (a == 0 || b == 0) {
    return a | b;
  }
  return u64_min(a, b);
}

static void qxconn_ready(qxconn* c, const qxtp* peer) {
  c->peer = *peer;
  c->st   = QXCONN_ST_OPEN;
  c->idle_ms =
      qxconn_idle_of(c->local.max_idle_timeout_ms, peer->max_idle_timeout_ms);
  qxconn_fc_ready(c);
  c->ev->on_ready(c->ctx);
}

/* The Transport Parameters field; a Length past the record end is
 * FRAME_ENCODING_ERROR (3.2). */
static int qxconn_tp_span(qxconn_rx* r, wired_span* params) {
  usz o   = r->off + r->tl;
  u64 len = 0;
  if (!varint_take(r->rec, &o, &len) || len > r->rec.n - o) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return 0;
  }
  *params = wired_span_of(r->rec.p + o, (usz)len);
  r->off  = o + (usz)len;
  return 1;
}

/* qxtp_take leaves its output undefined on error: decode into a copy so
 * the default max_record_size still bounds our CONNECTION_CLOSE. */
static void qxconn_tp_accept(qxconn_rx* r) {
  wired_span params = {0, 0};
  qxtp       peer;
  u64        e;
  if (!qxconn_tp_span(r, &params)) {
    return;
  }
  e = qxtp_take(params, &peer);
  if (e) {
    qxconn_fail(r->c, e, r->type);
    return;
  }
  qxconn_ready(r->c, &peer);
}

/* 4.2: QX_TRANSPORT_PARAMETERS only as the first frame. */
void qxconn_rx_tp(qxconn_rx* r) {
  if (r->c->st != QXCONN_ST_WAIT_TP) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, r->type);
    return;
  }
  qxconn_tp_accept(r);
}
