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

/* 1 for a slot in the poll set: qxsrv_poll_slot and qxsrv_keep_slot must
 * agree, or revents land on the wrong slot. */
static int qxsrv_polled(const qxsrv_conn* c) { return c->phase != QXSRV_FREE; }

/* POLLIN always (records, close_notify, FIN); POLLOUT while the ring holds
 * bytes. */
static usz qxsrv_poll_slot(const qxsrv_conn* c, i64* fd, u16* ev) {
  if (!qxsrv_polled(c)) {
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

/* timeout_us cut to the next slot deadline (0 once it has passed). */
static u64 qxsrv_timeout(const qxsrv* q, u64 timeout_us, u64 now_us) {
  u64 d = qxsrv_next_deadline_ms(q) * 1000;
  if (!d) {
    return timeout_us;
  }
  return u64_min(timeout_us, d > now_us ? d - now_us : 0);
}

/* q's part of the pollfds, in qxsrv_poll_set's order. */
static usz qxsrv_poll_fill(const qxsrv* q, pollfd* p) {
  i64 fds[QXSRV_POLL_MAX - POLL_WAIT_MAX];
  u16 ev[QXSRV_POLL_MAX - POLL_WAIT_MAX];
  usz m = qxsrv_poll_set(q, fds, ev, QXSRV_POLL_MAX - POLL_WAIT_MAX);
  for (usz i = 0; i < m; i++) {
    poll_fill_readable(&p[i], fds[i]);
    p[i].events = ev[i];
  }
  return m;
}

static usz qxsrv_keep_slot(qxsrv_conn* c, const pollfd* p) {
  if (!qxsrv_polled(c)) {
    return 0;
  }
  c->rev = p->revents;
  return 1;
}

static usz qxsrv_keep_lfd(qxsrv* q, const pollfd* p, usz m) {
  usz k   = q->lfd >= 0 && m;
  q->lrev = k ? p[0].revents : 0;
  return k;
}

/* The revents back where qxsrv_poll_set took the m fds from; the next
 * step reads only what was flagged. */
static void qxsrv_poll_keep(qxsrv* q, const pollfd* p, usz m) {
  usz k = qxsrv_keep_lfd(q, p, m);
  for (usz i = 0; i < QXSRV_MAX_CONNS && k < m; i++) {
    k += qxsrv_keep_slot(&q->conns[i], p + k);
  }
  q->rdy = 1;
}

i64 qxsrv_poll_wait(
    qxsrv* q, const i64* udp, usz n, u64 timeout_us, u64 now_us) {
  pollfd p[QXSRV_POLL_MAX];
  usz    m;
  i64    r;
  for (usz i = 0; i < n; i++) {
    poll_fill_readable(&p[i], udp[i]);
  }
  m = qxsrv_poll_fill(q, p + n);
  /* (u64)-1, srvrun's "no bound", becomes poll's -1 */
  r = wired_arch_poll_us(
      p, (i64)(n + m), (i64)qxsrv_timeout(q, timeout_us, now_us));
  if (r >= 0) {
    qxsrv_poll_keep(q, p + n, m);
  }
  return r;
}
