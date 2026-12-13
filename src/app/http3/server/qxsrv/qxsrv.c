#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* Static, never in wired_srvrun_env: apps without QMux keep the env size,
 * and the per-slot TLS/QMux buffers bring it near 26 MiB. */
static qxsrv g_qxsrv = {.lfd = -1};
_Static_assert(sizeof(qxsrv) <= (32u << 20), "qxsrv exceeds its budget");

qxsrv* qxsrv_active(void) { return g_qxsrv.live ? &g_qxsrv : 0; }

static u32 qxsrv_or(u32 v, u32 dflt) { return v ? v : dflt; }

/* opt->qmux_port on the dual-stack :: (or bind_ipv4), as the UDP
 * listeners bind. */
static i64 qxsrv_listen(const wired_srvrun_opt* opt) {
  sockaddr sa;
  wired_udp_addr(&sa, opt->qmux_port, opt->bind_ipv4);
  return tcpl_open(&sa, WIRED_AF_INET6);
}

/* RFC 9000 10.1: the idle timeout srvrun advertises over QUIC (0 = its
 * 30 s default). */
#define QXSRV_IDLE_DEFAULT_MS 30000

/* The MoQT-over-QMux parameters (draft-ietf-quic-qmux-02 5). */
static qxtp qxsrv_local_tp(const wired_srvboot_id* id) {
  qxtp tp = {
      .max_idle_timeout_ms =
          id->idle_timeout_ms ? id->idle_timeout_ms : QXSRV_IDLE_DEFAULT_MS,
      .initial_max_data                    = 1048576,
      .initial_max_stream_data_bidi_local  = 262144,
      .initial_max_stream_data_bidi_remote = 262144,
      .initial_max_stream_data_uni         = 262144,
      .initial_max_streams_bidi            = 100,
      .initial_max_streams_uni             = 100,
      .max_record_size                     = QXREC_MAX,
      .max_datagram_frame_size             = QXREC_MAX,
      .reset_stream_at                     = 1};
  return tp;
}

/* The run's certificate (no session tickets over TCP). */
static void qxsrv_identity(qxsrv* q, const wired_srvboot_id* id) {
  q->id = (sdrv_init_in){
      .sign_priv   = id->cert_seed,
      .chain       = id->chain,
      .chain_count = id->chain_count,
      .san_ipv4    = id->san_ipv4,
      .now_secs    = id->now_secs};
  q->tls   = (tlss_cfg){.id = &q->id};
  q->local = qxsrv_local_tp(id);
  q->ev    = &qxsrv_noev;
}

qxsrv* qxsrv_start(const srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  i64 fd;
  if (qxsrv_active()) {
    return 0;
  }
  fd = qxsrv_listen(opt);
  if (fd < 0) {
    return 0;
  }
  g_qxsrv.lfd         = fd;
  g_qxsrv.live        = 1;
  g_qxsrv.shut_ms     = 0;
  g_qxsrv.pending     = 0;
  g_qxsrv.pending_max = (u32)u64_min(
      qxsrv_or(opt->qmux_pending_max, QXSRV_PENDING_DEFAULT),
      QXSRV_MAX_CONNS / 2);
  g_qxsrv.hs_timeout_ms =
      qxsrv_or(opt->qmux_hs_timeout_ms, QXSRV_HS_TIMEOUT_MS);
  g_qxsrv.tp_timeout_ms =
      qxsrv_or(opt->qmux_tp_timeout_ms, QXSRV_TP_TIMEOUT_MS);
  qxsrv_identity(&g_qxsrv, cfg->id);
  return &g_qxsrv;
}

void qxsrv_set_conn_ev(qxsrv* q, const qxconn_ev* ev) { q->ev = ev; }

/* The session ends (7.4) unless qxconn never started; the slot is wiped
 * (TLS secrets included) and freed. */
void qxsrv_drop(qxsrv* q, qxsrv_conn* c) {
  if (c->qx.ev) {
    qxconn_abort(&c->qx, QXCONN_CAUSE_ABRUPT);
  }
  wired_arch_close(c->fd);
  q->pending -= (u32)c->pending;
  bytes_memset(c, 0, sizeof *c);
}

void qxsrv_close_all(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase != QXSRV_FREE) {
      qxsrv_drop(q, &q->conns[i]);
    }
  }
}

void qxsrv_stop(qxsrv* q) {
  qxsrv_close_all(q);
  if (q->lfd >= 0) {
    wired_arch_close(q->lfd);
  }
  q->lfd     = -1;
  q->live    = 0;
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
 * closed at once, so half-open connects never take established slots.
 * A free slot is all zero (qxsrv_drop wipes it). */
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
  c->fd          = fd;
  c->phase       = QXSRV_TLS;
  c->accepted_ms = now_ms;
  c->deadline_ms = now_ms + q->hs_timeout_ms;
  c->pending     = 1;
  tlss_init(&c->tls, &q->tls);
  q->pending++;
  return 1;
}

/* QMUX deadlines only wake the wait: qxconn_tick closes those. */
static int qxsrv_expired(const qxsrv_conn* c, u64 now_ms) {
  return c->phase != QXSRV_FREE && c->phase != QXSRV_QMUX &&
         now_ms >= c->deadline_ms;
}

static void qxsrv_timers(qxsrv* q, u64 now_ms) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qxsrv_expired(&q->conns[i], now_ms)) {
      qxsrv_drop(q, &q->conns[i]);
    }
  }
}

static void qxsrv_conns(qxsrv* q, u64 now_ms) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase != QXSRV_FREE) {
      qxsrv_conn_step(q, &q->conns[i], now_ms);
    }
  }
}

/* While the srvrun shutdown word is set (SIGTERM). */
static void qxsrv_shut_check(qxsrv* q, u64 now_ms) {
  if (__atomic_load_n(wired_srvrun_shutdown_word(), __ATOMIC_ACQUIRE)) {
    qxsrv_shutdown(q, now_ms);
  }
}

void qxsrv_step(qxsrv* q, const srvrun_cfg* cfg, u64 now_ms) {
  usz n = 0;
  (void)cfg;
  qxsrv_shut_check(q, now_ms);
  /* bounded: a connect flood cannot hold the step */
  while (n < QXSRV_MAX_CONNS && qxsrv_accept_one(q, now_ms)) {
    n++;
  }
  qxsrv_conns(q, now_ms);
  qxsrv_timers(q, now_ms);
}

/* The slot index of s inside g_qxsrv.conns, or QXSRV_MAX_CONNS. */
static usz qxsrv_slot_of(const wired_wt_session* s) {
  usz base = (usz)&g_qxsrv.conns[0].sess;
  usz off  = (usz)s - base;
  return off % sizeof(qxsrv_conn) ? QXSRV_MAX_CONNS : off / sizeof(qxsrv_conn);
}

int qxsrv_owns(const wired_wt_session* s, u32 gen) {
  usz i = qxsrv_slot_of(s);
  return i < QXSRV_MAX_CONNS && gen != 0 && g_qxsrv.conns[i].sess.gen == gen;
}

qxsrv_conn* qxsrv_conn_of(wired_wt_session* s, u32 gen) {
  return qxsrv_owns(s, gen) ? &g_qxsrv.conns[qxsrv_slot_of(s)] : 0;
}
