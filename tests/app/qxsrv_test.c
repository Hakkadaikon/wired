#include "app/qxsrv_fixture.h"
#include "transport/packet/header/packet/pad.h"

/* qxsrv: the TCP listener, its slots, the pending bound and the handshake
 * timer, and its place in srvrun's wait (draft-ietf-quic-qmux-02 runs over
 * TCP beside the UDP QUIC path). */

static void test_qxsrv_accept_counts_pending(void) {
  qxsrv* q = qxsrvt_start(0);
  i64    a, b;
  CHECK(q != 0);
  if (!q) {
    return;
  }
  a = qxsrvt_connect();
  b = qxsrvt_connect();
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(q->pending == 2);
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 2);
  tcpc_close(a);
  tcpc_close(b);
  qxsrvt_stop();
}

static void test_qxsrv_pending_cap_closes_at_accept(void) {
  qxsrv* q = qxsrvt_start(2);
  i64    c[3];
  if (!q) {
    CHECK(0);
    return;
  }
  for (int i = 0; i < 3; i++) {
    c[i] = qxsrvt_connect();
  }
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(qxsrvt_eof(c[2]));
  CHECK(q->pending == 2);
  for (int i = 0; i < 3; i++) {
    tcpc_close(c[i]);
  }
  qxsrvt_stop();
}

static void test_qxsrv_pending_clamped(void) {
  qxsrv* q = qxsrvt_start(100);
  CHECK(q != 0 && q->pending_max == QXSRV_MAX_CONNS / 2);
  q = qxsrvt_start(0);
  CHECK(q != 0 && q->pending_max == QXSRV_PENDING_DEFAULT);
  qxsrvt_stop();
}

static void test_qxsrv_handshake_timeout_closes(void) {
  qxsrv* q  = qxsrvt_start(0);
  u64    t0 = 1000;
  i64    c;
  if (!q) {
    CHECK(0);
    return;
  }
  c = qxsrvt_connect();
  qxsrv_step(q, &qxsrvt_cfg, t0);
  CHECK(qxsrv_next_deadline_ms(q) == t0 + QXSRV_HS_TIMEOUT_MS);
  qxsrv_step(q, &qxsrvt_cfg, t0 + QXSRV_HS_TIMEOUT_MS + 1);
  CHECK(qxsrvt_eof(c));
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  CHECK(q->pending == 0);
  CHECK(qxsrv_next_deadline_ms(q) == 0);
  tcpc_close(c);
  qxsrvt_stop();
}

/* With the TCP side on, the step never sleeps in the single-socket
 * recvmmsg: a TCP connect alone ends the wait. */
static void test_qxsrv_tcp_served_while_udp_idle(void) {
  static u8    storage[2][XSKSETUP_FRAME_SIZE];
  mmsg_buf     bufs[2];
  srvrun_state st = qxsrvt_state();
  qxsrv*       q  = qxsrvt_start(0);
  i64          u  = qxsrvt_udp(QXSRVT_UDP_PORT);
  i64          c;
  if (!q || u < 0) {
    CHECK(0); /* no sockets: the step below could block */
    return;
  }
  qxsrvt_cfg.fd = u;
  bufs[0].buf   = wired_mspan_of(storage[0], sizeof storage[0]);
  bufs[1].buf   = wired_mspan_of(storage[1], sizeof storage[1]);
  CHECK(srvrun_recv_blocks_unbounded(&qxsrvt_cfg, &st) == 0);
  c = qxsrvt_connect();
  CHECK(qxsrvt_dog_start());
  srvrun_step(&qxsrvt_cfg, &st, bufs, 2);
  CHECK(qxsrvt_dog_stop()); /* the connect, not the guard, ended the wait */
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 1);
  tcpc_close(c);
  wired_udp_close(u);
  qxsrvt_stop();
}

/* Handshake timeout for the wait-cut test: well under the guard. */
#define QXSRVT_HS_SHORT_MS 50
/* Scheduling slack allowed past the deadline. */
#define QXSRVT_SLACK_MS 1000

/* With nothing else to wake it, the wait ends at the slot's deadline and
 * the timer frees the slot. */
static void test_qxsrv_wait_cut_to_deadline(void) {
  static u8    storage[2][XSKSETUP_FRAME_SIZE];
  mmsg_buf     bufs[2];
  srvrun_state st = qxsrvt_state();
  qxsrv*       q  = qxsrvt_start_hs(0, QXSRVT_HS_SHORT_MS);
  i64          u  = qxsrvt_udp(QXSRVT_UDP_PORT);
  i64          c;
  u64          t0, took;
  if (!q || u < 0) {
    CHECK(0);
    return;
  }
  qxsrvt_cfg.fd = u;
  bufs[0].buf   = wired_mspan_of(storage[0], sizeof storage[0]);
  bufs[1].buf   = wired_mspan_of(storage[1], sizeof storage[1]);
  c             = qxsrvt_connect();
  qxsrv_step(q, &qxsrvt_cfg, clock_mono_ms());
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 1);
  CHECK(qxsrvt_dog_start());
  t0 = clock_mono_ms();
  srvrun_step(&qxsrvt_cfg, &st, bufs, 2);
  took = clock_mono_ms() - t0;
  /* the wake normally lands at or past the deadline and frees the slot in
   * the same step; a second step (guarded) only if it did not */
  if (qxsrvt_count(q, QXSRV_FREE) != QXSRV_MAX_CONNS) {
    srvrun_step(&qxsrvt_cfg, &st, bufs, 2);
  }
  CHECK(qxsrvt_dog_stop());
  CHECK(took < QXSRVT_HS_SHORT_MS + QXSRVT_SLACK_MS);
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  CHECK(q->pending == 0);
  tcpc_close(c);
  wired_udp_close(u);
  qxsrvt_stop();
}

/* The wait ends at the earlier of the QUIC side's deadline (the timeout it
 * passes) and the TCP slot's, whichever that is. */
static void test_qxsrv_wait_earlier_of_quic_and_tcp(void) {
  static const struct {
    u64 quic_ms, tcp_ms;
  } t[] = {{20, 5000}, {5000, 20}};
  for (usz i = 0; i < 2; i++) {
    qxsrv* q = qxsrvt_start_hs(0, t[i].tcp_ms);
    i64    u = qxsrvt_udp(QXSRVT_UDP_PORT);
    i64    c;
    u64    t0;
    if (!q || u < 0) {
      CHECK(0);
      return;
    }
    c  = qxsrvt_connect();
    t0 = clock_mono_ms();
    qxsrv_step(q, &qxsrvt_cfg, t0);
    CHECK(qxsrv_next_deadline_ms(q) == t0 + t[i].tcp_ms);
    CHECK(qxsrv_poll_wait(q, &u, 1, t[i].quic_ms * 1000, t0 * 1000) == 0);
    CHECK(clock_mono_ms() - t0 >= 19); /* ms truncation */
    CHECK(clock_mono_ms() - t0 < 20 + QXSRVT_SLACK_MS);
    tcpc_close(c);
    wired_udp_close(u);
    qxsrvt_stop();
  }
}

/* RFC 9000 6: a long header with an unknown version is answered with
 * Version Negotiation, here while QXSRV_MAX_CONNS TCP clients sit idle. */
static void test_qxsrv_udp_served_with_idle_tcp(void) {
  static u8        storage[2][XSKSETUP_FRAME_SIZE];
  static u8        dg[MIN_INITIAL_DATAGRAM];
  static u8        scid[6] = {1, 2, 3, 4, 5, 6};
  static i64       tcp[QXSRV_MAX_CONNS];
  u8               rx[256];
  mmsg_buf         bufs[2];
  wired_srvboot_id id = {0};
  sockaddr         to;
  srvrun_state     st = qxsrvt_state();
  qxsrv*           q  = qxsrvt_start(0);
  i64              u  = qxsrvt_udp(QXSRVT_UDP_PORT);
  i64              cl = wired_udp_socket();
  if (!q || u < 0) {
    CHECK(0);
    return;
  }
  id.scid       = scid;
  id.scid_len   = sizeof scid;
  qxsrvt_cfg.fd = u;
  qxsrvt_cfg.id = &id;
  bufs[0].buf   = wired_mspan_of(storage[0], sizeof storage[0]);
  bufs[1].buf   = wired_mspan_of(storage[1], sizeof storage[1]);
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    tcp[i] = qxsrvt_connect();
  }
  /* long header, version 0x1a2a3a4a, dcid len 8, scid len 0 */
  dg[0] = 0xc0;
  dg[1] = 0x1a, dg[2] = 0x2a, dg[3] = 0x3a, dg[4] = 0x4a;
  dg[5]  = 8;
  dg[14] = 0;
  wired_udp_addr(&to, QXSRVT_UDP_PORT, qxsrvt_lo4);
  wired_udp_send(cl, &to, wired_span_of(dg, sizeof dg));
  srvrun_step(&qxsrvt_cfg, &st, bufs, 2);
  poll_wait_readable(cl, 1000);
  CHECK(wired_arch_read(cl, rx, sizeof rx) > 0);
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    tcpc_close(tcp[i]);
  }
  wired_udp_close(cl);
  wired_udp_close(u);
  qxsrvt_stop();
}

/* serve_env with qmux_port = qport plus busy_poll/xdp returns 0 (the
 * guard never firing) and leaves the UDP port free. */
static void qxsrvt_refused(u16 qport, int busy_poll, wired_srvxdp* xdp) {
  static u8              scid[6] = {1, 2, 3, 4, 5, 6};
  wired_srvboot_id       id      = {0};
  wired_srvrun_handler   h       = {0};
  wired_srvrun_obs       obs     = {0};
  const wired_srvrun_opt opt     = {
      .incoming_cpu       = -1,
      .core_id            = -1,
      .busy_poll          = busy_poll,
      .xdp                = xdp,
      .no_signal_handlers = 1,
      .qmux_port          = qport};
  i64 u;
  int r;
  id.scid     = scid;
  id.scid_len = sizeof scid;
  CHECK(qxsrvt_dog_start());
  r = wired_srvrun_serve_env(&g_srvrun_env, QXSRVT_UDP_PORT, &id, h, obs, &opt);
  CHECK(qxsrvt_dog_stop());
  CHECK(r == 0);
  u = qxsrvt_udp(QXSRVT_UDP_PORT);
  CHECK(u >= 0);
  wired_udp_close(u);
}

static void test_qxsrv_refused_second_env(void) {
  qxsrv* q = qxsrvt_start(0);
  CHECK(q != 0);
  qxsrvt_refused(QXSRVT_PORT + 2, 0, 0);
  CHECK(qxsrv_active() == q); /* the running side is untouched */
  qxsrvt_stop();
}

static void test_qxsrv_restart_after_run_returns(void) {
  qxsrv* q = qxsrvt_start(0);
  CHECK(q != 0 && qxsrv_active() == q && q->lfd >= 0);
  qxsrv_stop(qxsrv_active());
  CHECK(qxsrv_active() == 0);
  CHECK(q == 0 || q->lfd == -1); /* -1, not 0: fd 0 is a valid fd */
  CHECK(qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt) != 0);
  qxsrvt_stop();
}

static void test_qxsrv_refused_busy_poll(void) {
  qxsrvt_stop();
  qxsrvt_refused(QXSRVT_PORT + 2, 1, 0);
  CHECK(qxsrv_active() == 0);
}

/* The AF_XDP driver never calls poll(2) either; the refusal comes before
 * the driver is touched, so the pointer is never dereferenced. */
static void test_qxsrv_refused_xdp(void) {
  static u8 dummy[1];
  qxsrvt_stop();
  qxsrvt_refused(QXSRVT_PORT + 2, 0, (wired_srvxdp*)dummy);
  CHECK(qxsrv_active() == 0);
}

/* qmux_port already taken: the run returns 0 with its UDP socket closed
 * again and no TCP side left active. */
static void test_qxsrv_bind_collision_refused(void) {
  sockaddr sa;
  i64      occ;
  qxsrvt_stop();
  wired_udp_addr(&sa, QXSRVT_PORT + 3, (const u8[4]){0, 0, 0, 0});
  occ = tcpl_open(&sa, WIRED_AF_INET6);
  CHECK(occ >= 0);
  qxsrvt_refused(QXSRVT_PORT + 3, 0, 0);
  CHECK(qxsrv_active() == 0);
  wired_arch_close(occ);
}

/* Readiness from qxsrv_poll_wait gates the accept and each slot's read;
 * a step without a fresh poll (rdy 0) tries both, as before. */
static void test_qxsrv_accept_waits_for_pollin(void) {
  qxsrv* q = qxsrvt_start(0);
  i64    c = qxsrvt_connect();
  if (!q) {
    CHECK(0);
    return;
  }
  q->rdy  = 1;
  q->lrev = 0;
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 0); /* not flagged: still queued */
  CHECK(qxsrv_poll_wait(q, 0, 0, 1000000, 1000000) > 0);
  CHECK(q->rdy && (q->lrev & POLLIN));
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 1);
  CHECK(q->rdy == 0); /* consumed by the step */
  tcpc_close(c);
  qxsrvt_stop();
}

static void test_qxsrv_unknown_readiness_accepts(void) {
  qxsrv* q = qxsrvt_start(0);
  i64    c = qxsrvt_connect();
  if (!q) {
    CHECK(0);
    return;
  }
  q->rdy = 1;
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  qxsrv_step(q, &qxsrvt_cfg, 1000); /* rdy cleared: tries the accept */
  CHECK(qxsrvt_count(q, QXSRV_TLS) == 1);
  tcpc_close(c);
  qxsrvt_stop();
}

/* A partial TLS header (no alert yet) shows whether the slot was read. */
static void test_qxsrv_read_waits_for_pollin(void) {
  static const u8 part[3] = {0x16, 0x03, 0x01};
  qxsrv*          q       = qxsrvt_start(0);
  i64             c       = qxsrvt_connect();
  if (!q) {
    CHECK(0);
    return;
  }
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(tcpc_send(c, wired_span_of(part, sizeof part)) == sizeof part);
  q->rdy          = 1;
  q->conns[0].rev = 0;
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(q->conns[0].tls.rx_len == 0);
  CHECK(qxsrv_poll_wait(q, 0, 0, 1000000, 1000000) > 0);
  CHECK(q->conns[0].rev & POLLIN);
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(q->conns[0].tls.rx_len == sizeof part);
  tcpc_close(c);
  qxsrvt_stop();
}

/* POLLHUP (or POLLERR) without POLLIN still reads, sees EOF and reaps. */
static void test_qxsrv_pollhup_reaps(void) {
  qxsrv* q = qxsrvt_start(0);
  i64    c = qxsrvt_connect();
  if (!q) {
    CHECK(0);
    return;
  }
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  tcpc_close(c);
  poll_wait_readable(q->conns[0].fd, 1000);
  q->rdy          = 1;
  q->lrev         = 0;
  q->conns[0].rev = POLLHUP;
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  qxsrvt_stop();
}

/* A free slot 0 is skipped in the poll set: the revents of the live
 * slot 1 land on conns[1], not conns[0]. */
static void test_qxsrv_poll_maps_past_free_slot(void) {
  static const u8 part[3] = {0x16, 0x03, 0x01};
  qxsrv*          q       = qxsrvt_start(0);
  i64             a       = qxsrvt_connect();
  i64             b       = qxsrvt_connect();
  if (!q) {
    CHECK(0);
    return;
  }
  qxsrv_step(q, &qxsrvt_cfg, 1000);
  qxsrv_drop(q, &q->conns[0]);
  CHECK(tcpc_send(b, wired_span_of(part, sizeof part)) == sizeof part);
  CHECK(qxsrv_poll_wait(q, 0, 0, 1000000, 1000000) > 0);
  CHECK(q->conns[0].phase == QXSRV_FREE && q->conns[0].rev == 0);
  CHECK(q->conns[1].rev & POLLIN);
  tcpc_close(a);
  tcpc_close(b);
  qxsrvt_stop();
}

/* A poll result never outlives a stop: the next start begins unknown. */
static void test_qxsrv_restart_clears_readiness(void) {
  qxsrv* q = qxsrvt_start(0);
  if (!q) {
    CHECK(0);
    return;
  }
  q->rdy  = 1;
  q->lrev = POLLIN;
  qxsrv_stop(q);
  CHECK(q->rdy == 0 && q->lrev == 0);
  q->rdy  = 1;
  q->lrev = POLLIN;
  q       = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  CHECK(q != 0 && q->rdy == 0 && q->lrev == 0);
  qxsrvt_stop();
}

void test_qxsrv(void) {
  test_qxsrv_poll_maps_past_free_slot();
  test_qxsrv_restart_clears_readiness();
  test_qxsrv_accept_waits_for_pollin();
  test_qxsrv_unknown_readiness_accepts();
  test_qxsrv_read_waits_for_pollin();
  test_qxsrv_pollhup_reaps();
  test_qxsrv_accept_counts_pending();
  test_qxsrv_pending_cap_closes_at_accept();
  test_qxsrv_pending_clamped();
  test_qxsrv_handshake_timeout_closes();
  test_qxsrv_tcp_served_while_udp_idle();
  test_qxsrv_wait_cut_to_deadline();
  test_qxsrv_wait_earlier_of_quic_and_tcp();
  test_qxsrv_udp_served_with_idle_tcp();
  test_qxsrv_refused_second_env();
  test_qxsrv_restart_after_run_returns();
  test_qxsrv_refused_busy_poll();
  test_qxsrv_refused_xdp();
  test_qxsrv_bind_collision_refused();
}
