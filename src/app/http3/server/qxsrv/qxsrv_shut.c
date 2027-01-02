#include "app/http3/core/h3/frame.h"
#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Process shutdown of the TCP side: no new accepts, each QMux session
 * closed with 0x1d -- H3_NO_ERROR for h3qx (RFC 9114 8.1), 0 for
 * moqt-NNqx -- (then close_notify and the drain,
 * draft-ietf-quic-qmux-02 7.2; over WebSocket a Close 1001 follows the
 * 0x1d, RFC 6455 7.4.1), handshakes (TLS, or an HTTP/1.1 request)
 * dropped, and after min(QXSRV_DRAIN_MS, idle timeout) every slot
 * closed. */

static const u8 qxsrv_handshakes[] = {
    [QXSRV_PROXY] = 1, [QXSRV_TLS] = 1,   [QXSRV_WS_HEAD] = 1,
    [QXSRV_POST] = 1,  [QXSRV_DRAIN] = 0,
};

static int qxsrv_handshaking(const qxsrv_conn* c) {
  return qxsrv_handshakes[c->phase];
}

static u64 qxsrv_shut_code(const qxsrv_conn* c) {
  return qxsrv_routes_h3(c) ? H3_NO_ERROR : 0;
}

static void qxsrv_shut_one(qxsrv* q, qxsrv_conn* c) {
  if (c->phase == QXSRV_QMUX) {
    qxsrv_close(c, qxsrv_shut_code(c), wired_span_of(0, 0));
    return;
  }
  if (qxsrv_handshaking(c)) {
    qxsrv_drop(q, c);
  }
}

static u64 qxsrv_shut_wait(const qxsrv* q) {
  u64 idle = q->local.max_idle_timeout_ms;
  return idle ? u64_min(idle, QXSRV_DRAIN_MS) : QXSRV_DRAIN_MS;
}

static void qxsrv_shut_begin(qxsrv* q, u64 now_ms) {
  wired_arch_close(q->lfd);
  q->lfd     = -1;
  q->shut_ms = now_ms + qxsrv_shut_wait(q);
}

/* Every step: a 0x1d the ring had no room for is retried. */
static void qxsrv_shut_slots(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    qxsrv_shut_one(q, &q->conns[i]);
  }
}

void qxsrv_shutdown(qxsrv* q, u64 now_ms) {
  if (!q->shut_ms) {
    qxsrv_shut_begin(q, now_ms);
  }
  qxsrv_shut_slots(q);
  if (now_ms >= q->shut_ms) {
    qxsrv_close_all(q);
  }
}

static usz qxsrv_used(const qxsrv* q) {
  usz n = 0;
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    n += q->conns[i].phase != QXSRV_FREE;
  }
  return n;
}

int qxsrv_drained(const qxsrv* q) { return !q || qxsrv_used(q) == 0; }
