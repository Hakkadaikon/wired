#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Connection termination over TLS/TCP (draft-ietf-quic-qmux-02 7; RFC
 * 9846 6.1): CONNECTION_CLOSE or idle, then close_notify, SHUT_WR and a
 * bounded drain until the peer shuts its side; EOF, a reset or a TLS error
 * closes at once (7.4). */

static int qxsrv_qmux_closing(const qxsrv_conn* c) {
  return c->phase == QXSRV_QMUX && qxconn_state(&c->qx) >= QXCONN_ST_CLOSING;
}

/* A close already under way (DRAIN, or qxconn closing before the settle). */
static int qxsrv_closing(const qxsrv_conn* c) {
  return c->phase == QXSRV_DRAIN || qxsrv_qmux_closing(c);
}

int qxsrv_close(qxsrv_conn* c, u64 code, wired_span reason) {
  wired_obuf o;
  int        ok;
  if (qxsrv_closing(c)) {
    return 1;
  }
  if (c->phase != QXSRV_QMUX) {
    return 0;
  }
  o  = qxsrv_pt(c);
  ok = qxconn_close(&c->qx, code, reason, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

/* The peer's transport parameters are processed: no longer half-open. */
static void qxsrv_unpend(qxsrv* q, qxsrv_conn* c) {
  if (c->pending && qxconn_state(&c->qx) == QXCONN_ST_OPEN) {
    c->pending = 0;
    q->pending--;
  }
}

/* min(QXSRV_DRAIN_MS, idle timeout). */
static u64 qxsrv_drain_ms(const qxsrv_conn* c) {
  u64 idle = qxconn_idle_ms(&c->qx);
  return idle ? u64_min(idle, QXSRV_DRAIN_MS) : QXSRV_DRAIN_MS;
}

/* RFC 9846 6.1: our close_notify, retried until the ring takes it; over
 * WebSocket only after our Close frame, retried the same way. */
static void qxsrv_settle_drain(qxsrv* q, qxsrv_conn* c) {
  wired_obuf o;
  if (c->notified || !qxsrv_ws_bye(q, c)) {
    return;
  }
  o           = qxsrv_tx_room(c);
  c->notified = tlss_close(&c->tls, &o) != 0;
  c->tx_total += o.len;
}

/* The peer's close_notify, or its WebSocket Close
 * (draft-lcurley-qmux-websocket-01 6), with no CONNECTION_CLOSE. */
static int qxsrv_peer_ended(const qxsrv_conn* c) {
  return c->tls.state == TLSS_CLOSED || qxsrv_ws_peer(c);
}

static void qxsrv_settle_peer(qxsrv_conn* c) {
  if (qxsrv_peer_ended(c)) {
    qxconn_abort(&c->qx, QXCONN_CAUSE_TRANSPORT_CLOSE);
  }
}

/* 7.2/7.3: once qxconn closes (our CONNECTION_CLOSE, the peer's, an error
 * or idle with no frame) the held views are dropped and the drain starts.
 * The peer ending the transport without a CONNECTION_CLOSE ends the
 * session as a clean transport close (QXCONN_CAUSE_TRANSPORT_CLOSE) and
 * drains the same way. DRAIN starts even when the Close frame does not
 * fit yet, so the drain timer bounds a peer that never reads. */
static void qxsrv_settle_qmux(qxsrv* q, qxsrv_conn* c) {
  qxsrv_unpend(q, c);
  qxsrv_settle_peer(c);
  if (qxconn_state(&c->qx) < QXCONN_ST_CLOSING) {
    return;
  }
  bytes_memset(c->views, 0, sizeof c->views);
  c->phase       = QXSRV_DRAIN;
  c->deadline_ms = c->now_ms + qxsrv_drain_ms(c);
  qxsrv_settle_drain(q, c);
}

static void qxsrv_phase_none(qxsrv* q, qxsrv_conn* c) { (void)q, (void)c; }

static void (*const qxsrv_settle_by[])(qxsrv*, qxsrv_conn*) = {
    [QXSRV_FREE] = qxsrv_phase_none,    [QXSRV_PROXY] = qxsrv_phase_none,
    [QXSRV_TLS] = qxsrv_phase_none,     [QXSRV_QMUX] = qxsrv_settle_qmux,
    [QXSRV_WS_HEAD] = qxsrv_phase_none, [QXSRV_POST] = qxsrv_phase_none,
    [QXSRV_DRAIN] = qxsrv_settle_drain,
};

void qxsrv_settle(qxsrv* q, qxsrv_conn* c) { qxsrv_settle_by[c->phase](q, c); }

#define QXSRV_NEVER ((u64) - 1)

/* The next qxconn timer: the first-frame deadline, then the idle one. */
static u64 qxsrv_tp_due(const qxconn* x) {
  return x->tp_timeout_ms ? x->start_ms + x->tp_timeout_ms : QXSRV_NEVER;
}

static u64 qxsrv_idle_due(const qxconn* x) {
  return x->idle_ms ? x->last_ms + x->idle_ms + 1 : QXSRV_NEVER;
}

static void qxsrv_reap_qmux(qxsrv* q, qxsrv_conn* c) {
  (void)q;
  c->deadline_ms = qxconn_state(&c->qx) == QXCONN_ST_WAIT_TP
                       ? qxsrv_tp_due(&c->qx)
                       : qxsrv_idle_due(&c->qx);
}

static int qxsrv_can_shut(const qxsrv_conn* c) {
  return c->notified && !qxsrv_tx_queued(c) && !c->shut;
}

/* The peer's close_notify, or its WebSocket Close (RFC 6455 7.1.1), ends
 * the drain; an HTTP refusal has none. */
static int qxsrv_drain_ok(const qxsrv_conn* c) {
  return c->hangup || c->tls.state == TLSS_CLOSED || qxsrv_ws_peer(c);
}

/* After SHUT_WR, once drained (EOF and the timer end it too). */
static int qxsrv_drain_end(const qxsrv_conn* c) {
  return c->shut && qxsrv_drain_ok(c);
}

/* SHUT_WR once our close_notify is written (7.2); the drain end closes
 * (the peer's FIN reads as EOF, which closes too). */
static void qxsrv_reap_drain(qxsrv* q, qxsrv_conn* c) {
  if (qxsrv_can_shut(c)) {
    c->shut = tcpl_shutdown_wr(c->fd);
  }
  if (qxsrv_drain_end(c)) {
    qxsrv_drop(q, c);
  }
}

static void (*const qxsrv_reap_by[])(qxsrv*, qxsrv_conn*) = {
    [QXSRV_FREE] = qxsrv_phase_none,  [QXSRV_PROXY] = qxsrv_phase_none,
    [QXSRV_TLS] = qxsrv_phase_none,   [QXSRV_QMUX] = qxsrv_reap_qmux,
    [QXSRV_WS_HEAD] = qxsrv_ws_reap,  [QXSRV_POST] = qxsrv_post_reap,
    [QXSRV_DRAIN] = qxsrv_reap_drain,
};

/* EOF, a reset, a failed write or a TLS error (its alert had this step's
 * write): closed at once (7.4). */
static int qxsrv_dead(const qxsrv_conn* c) {
  return c->gone || c->tls.state < 0;
}

void qxsrv_reap(qxsrv* q, qxsrv_conn* c) {
  if (qxsrv_dead(c)) {
    qxsrv_drop(q, c);
    return;
  }
  qxsrv_reap_by[c->phase](q, c);
}
