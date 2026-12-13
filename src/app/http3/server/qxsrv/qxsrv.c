#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Static, never in wired_srvrun_env: apps without QMux keep the env size,
 * and the later per-slot TLS/QMux buffers bring it near 26 MiB. */
static qxsrv g_qxsrv = {.lfd = -1};
_Static_assert(sizeof(qxsrv) <= (32u << 20), "qxsrv exceeds its budget");

qxsrv* qxsrv_active(void) { return g_qxsrv.lfd >= 0 ? &g_qxsrv : 0; }

static u32 qxsrv_or(u32 v, u32 dflt) { return v ? v : dflt; }

/* opt->qmux_port on the dual-stack :: (or bind_ipv4), as the UDP
 * listeners bind. */
static i64 qxsrv_listen(const wired_srvrun_opt* opt) {
  sockaddr sa;
  wired_udp_addr(&sa, opt->qmux_port, opt->bind_ipv4);
  return tcpl_open(&sa, WIRED_AF_INET6);
}

qxsrv* qxsrv_start(const srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  i64 fd;
  (void)cfg; /* the TLS tasks take the run's identity from it */
  if (qxsrv_active()) {
    return 0;
  }
  fd = qxsrv_listen(opt);
  if (fd < 0) {
    return 0;
  }
  g_qxsrv.lfd         = fd;
  g_qxsrv.pending     = 0;
  g_qxsrv.pending_max = (u32)u64_min(
      qxsrv_or(opt->qmux_pending_max, QXSRV_PENDING_DEFAULT),
      QXSRV_MAX_CONNS / 2);
  g_qxsrv.hs_timeout_ms =
      qxsrv_or(opt->qmux_hs_timeout_ms, QXSRV_HS_TIMEOUT_MS);
  g_qxsrv.tp_timeout_ms =
      qxsrv_or(opt->qmux_tp_timeout_ms, QXSRV_TP_TIMEOUT_MS);
  return &g_qxsrv;
}

static void qxsrv_close_slot(qxsrv* q, qxsrv_conn* c) {
  wired_arch_close(c->fd);
  q->pending -= (u32)c->pending;
  *c = (qxsrv_conn){0};
}

void qxsrv_close_all(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase != QXSRV_FREE) {
      qxsrv_close_slot(q, &q->conns[i]);
    }
  }
}

void qxsrv_stop(qxsrv* q) {
  qxsrv_close_all(q);
  wired_arch_close(q->lfd);
  q->lfd     = -1;
  q->pending = 0;
}

static qxsrv_conn* qxsrv_free_slot(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase == QXSRV_FREE) {
      return &q->conns[i];
    }
  }
  return 0;
}

/* A free slot while the pending bound has room, else 0. */
static qxsrv_conn* qxsrv_room(qxsrv* q) {
  return q->pending < q->pending_max ? qxsrv_free_slot(q) : 0;
}

/* One accept: 0 when none is waiting. With no room the connection is
 * closed at once, so half-open connects never take established slots. */
static int qxsrv_accept_one(qxsrv* q, u64 now_ms) {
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
  c = qxsrv_room(q);
  if (!c) {
    wired_arch_close(fd);
    return 1;
  }
  *c = (qxsrv_conn){
      .fd          = fd,
      .phase       = QXSRV_TLS,
      .accepted_ms = now_ms,
      .deadline_ms = now_ms + q->hs_timeout_ms,
      .pending     = 1};
  q->pending++;
  return 1;
}

static int qxsrv_expired(const qxsrv_conn* c, u64 now_ms) {
  return c->phase != QXSRV_FREE && now_ms >= c->deadline_ms;
}

static void qxsrv_timers(qxsrv* q, u64 now_ms) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qxsrv_expired(&q->conns[i], now_ms)) {
      qxsrv_close_slot(q, &q->conns[i]);
    }
  }
}

void qxsrv_step(qxsrv* q, const srvrun_cfg* cfg, u64 now_ms) {
  usz n = 0;
  (void)cfg; /* the read path (a later task) serves through it */
  /* bounded: a connect flood cannot hold the step */
  while (n < QXSRV_MAX_CONNS && qxsrv_accept_one(q, now_ms)) {
    n++;
  }
  qxsrv_timers(q, now_ms);
}
