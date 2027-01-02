/* Accepting one TCP connection into a slot (qxsrv.h). */
#include "app/http3/server/qxsrv/qxsrv_impl.h"

static qxsrv_conn* qxsrv_free_slot(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase == QXSRV_FREE) {
      return &q->conns[i];
    }
  }
  return 0;
}

/* A free slot for a connection from peer while the pending bound has room,
 * else 0. */
static qxsrv_conn* qxsrv_room(qxsrv* q, const sockaddr* peer) {
  int ok = q->pending < q->pending_max && qxsrv_proxy_admits(q, peer);
  return ok ? qxsrv_free_slot(q) : 0;
}

static qxsrv_phase qxsrv_first_phase(const qxsrv* q) {
  return q->proxy_n ? QXSRV_PROXY : QXSRV_TLS;
}

/* One accept: 0 when none is waiting. With no room, or from elsewhere than
 * the configured proxies, the connection is closed at once, so half-open
 * connects never take established slots. A free slot is all zero (qxsrv_drop
 * wipes it). */
int qxsrv_accept_one(qxsrv* q, u64 now_ms) {
  sockaddr    peer;
  i64         fd = tcpl_accept(q->lfd, &peer);
  qxsrv_conn* c;
  /* shortcut: any accept error (EMFILE, ENOBUFS) just ends this step's
   * loop, so a listener stuck readable on EMFILE wakes every poll until
   * fds free up; back off (drop the listener from the poll set for a
   * while) once a deployment hits fd limits. */
  if (fd < 0) {
    return 0;
  }
  c = qxsrv_room(q, &peer);
  if (!c) {
    wired_arch_close(fd);
    return 1;
  }
  c->fd          = fd;
  c->phase       = qxsrv_first_phase(q);
  c->peer        = peer;
  c->accepted_ms = now_ms;
  c->deadline_ms = now_ms + q->hs_timeout_ms;
  c->pending     = 1;
  tlss_init(&c->tls, &q->tls);
  q->pending++;
  return 1;
}
