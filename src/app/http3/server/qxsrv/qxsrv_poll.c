#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* pollfd entries of one wait: the UDP listeners, the TCP listener and one
 * per slot. */
#define QXSRV_POLL_MAX (POLL_WAIT_MAX + 1 + QXSRV_MAX_CONNS)

static usz qxsrv_poll_lfd(const qxsrv* q, i64* fds, u16* events, usz cap) {
  if (q->lfd < 0 || !cap) {
    return 0;
  }
  fds[0]    = q->lfd;
  events[0] = POLLIN;
  return 1;
}

/* POLLIN always (records, close_notify, FIN); POLLOUT while the ring holds
 * bytes. */
static usz qxsrv_poll_slot(const qxsrv_conn* c, i64* fd, u16* ev) {
  if (c->phase == QXSRV_FREE) {
    return 0;
  }
  *fd = c->fd;
  *ev = (u16)(POLLIN | (qxsrv_tx_queued(c) ? POLLOUT : 0));
  return 1;
}

usz qxsrv_poll_set(const qxsrv* q, i64* fds, u16* events, usz cap) {
  usz n = qxsrv_poll_lfd(q, fds, events, cap);
  for (usz i = 0; i < QXSRV_MAX_CONNS && n < cap; i++) {
    n += qxsrv_poll_slot(&q->conns[i], fds + n, events + n);
  }
  return n;
}

static int qxsrv_sooner(u64 best, const qxsrv_conn* c) {
  return c->phase != QXSRV_FREE && (best == 0 || c->deadline_ms < best);
}

u64 qxsrv_next_deadline_ms(const qxsrv* q) {
  u64 best = 0;
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qxsrv_sooner(best, &q->conns[i])) {
      best = q->conns[i].deadline_ms;
    }
  }
  return best;
}

/* timeout_ms cut to the next slot deadline (0 once it has passed). */
static u64 qxsrv_timeout(const qxsrv* q, u64 timeout_ms, u64 now_ms) {
  u64 d = qxsrv_next_deadline_ms(q);
  if (!d) {
    return timeout_ms;
  }
  return u64_min(timeout_ms, d > now_ms ? d - now_ms : 0);
}

i64 qxsrv_poll_wait(
    const qxsrv* q, const i64* udp, usz n, u64 timeout_ms, u64 now_ms) {
  pollfd p[QXSRV_POLL_MAX];
  i64    fds[QXSRV_POLL_MAX - POLL_WAIT_MAX];
  u16    ev[QXSRV_POLL_MAX - POLL_WAIT_MAX];
  usz    m = qxsrv_poll_set(q, fds, ev, QXSRV_POLL_MAX - POLL_WAIT_MAX);
  for (usz i = 0; i < n; i++) {
    poll_fill_readable(&p[i], udp[i]);
  }
  for (usz i = 0; i < m; i++) {
    poll_fill_readable(&p[n + i], fds[i]);
    p[n + i].events = ev[i];
  }
  /* (u64)-1, srvrun's "no bound", becomes poll's -1 */
  return wired_arch_poll(
      p, (i64)(n + m), (i64)qxsrv_timeout(q, timeout_ms, now_ms));
}
