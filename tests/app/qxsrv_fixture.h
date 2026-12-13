#ifndef TESTS_APP_QXSRV_FIXTURE_H
#define TESTS_APP_QXSRV_FIXTURE_H

/* The one shared qxsrv fixture: g_srvrun_env with a TCP side on
 * QXSRVT_PORT, plus loopback client helpers. Every test starts from a
 * stopped qxsrv (qxsrvt_start stops the previous one first). */

#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/platform/clock/mono.h"
#include "common/platform/thread/thread.h"
#include "test.h"
#include "transport/io/socket/poll/wait.h"
#include "transport/io/socket/tcp/tcpc.h"

#define QXSRVT_PORT 4531
#define QXSRVT_UDP_PORT 4532

static const u8         qxsrvt_lo4[4] = {127, 0, 0, 1};
static wired_srvrun_opt qxsrvt_opt;
static srvrun_cfg       qxsrvt_cfg;
static u8               qxsrvt_scid[6] = {1, 2, 3, 4, 5, 6};
/* A minimal identity: enough for srvrun_serve to route or drop a stray
 * datagram (the guard's poke) without a handshake. */
static wired_srvboot_id qxsrvt_id = {.scid = qxsrvt_scid, .scid_len = 6};

static void qxsrvt_stop(void) {
  qxsrv* q = qxsrv_active();
  if (q) {
    qxsrv_stop(q);
  }
  g_srvrun_env.qx = 0;
}

/* Stop any running TCP side, then start one with pending_max and the
 * handshake timeout hs_ms (0 = default); 0 when the bind failed. */
static qxsrv* qxsrvt_start_hs(u16 pending_max, u32 hs_ms) {
  qxsrvt_stop();
  qxsrvt_opt = (wired_srvrun_opt){
      .incoming_cpu       = -1,
      .core_id            = -1,
      .qmux_port          = QXSRVT_PORT,
      .qmux_pending_max   = pending_max,
      .qmux_hs_timeout_ms = hs_ms};
  qxsrvt_cfg = (srvrun_cfg){
      .fd = -1, .id = &qxsrvt_id, .env = &g_srvrun_env, .core_id = -1};
  g_srvrun_env.qx = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  return g_srvrun_env.qx;
}

static qxsrv* qxsrvt_start(u16 pending_max) {
  return qxsrvt_start_hs(pending_max, 0);
}

/* Hang guard: unless cancelled within QXSRVT_DOG_MS, request shutdown and
 * poke the UDP port, so a step or run that would block forever returns
 * and the test fails a CHECK instead of wedging the suite. */
#define QXSRVT_DOG_MS 2000

static int          qxsrvt_dog_done;
static wired_thread qxsrvt_dog_t;

static int qxsrvt_dog_cancelled(void) {
  return __atomic_load_n(&qxsrvt_dog_done, __ATOMIC_ACQUIRE);
}

static void qxsrvt_dog_run(void* arg) {
  u64      until = clock_mono_ms() + QXSRVT_DOG_MS;
  sockaddr to;
  i64      fd;
  (void)arg;
  while (!qxsrvt_dog_cancelled() && clock_mono_ms() < until) {
    wired_arch_poll(0, 0, 5);
  }
  if (qxsrvt_dog_cancelled()) {
    return;
  }
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  fd = wired_udp_socket();
  wired_udp_addr(&to, QXSRVT_UDP_PORT, qxsrvt_lo4);
  wired_udp_send(fd, &to, wired_span_of(qxsrvt_lo4, 1));
  wired_udp_close(fd);
}

static int qxsrvt_dog_start(void) {
  qxsrvt_dog_done = 0;
  return wired_thread_start(&qxsrvt_dog_t, qxsrvt_dog_run, 0) == 0;
}

/* Cancel the guard; 1 when it never fired (the shutdown word is reset
 * either way). */
static int qxsrvt_dog_stop(void) {
  int fired;
  __atomic_store_n(&qxsrvt_dog_done, 1, __ATOMIC_RELEASE);
  wired_thread_join(&qxsrvt_dog_t);
  fired = __atomic_load_n(wired_srvrun_shutdown_word(), __ATOMIC_ACQUIRE);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  return !fired;
}

/* A loopback client connected to QXSRVT_PORT, or -1. */
static i64 qxsrvt_connect(void) {
  sockaddr sa;
  i64      fd;
  int      r = 0;
  wired_udp_addr(&sa, QXSRVT_PORT, qxsrvt_lo4);
  fd = tcpc_open(&sa, WIRED_AF_INET);
  for (int i = 0; i < 100 && r == 0; i++) {
    r = tcpc_ready(fd);
    wired_arch_poll(0, 0, 5);
  }
  return r == 1 ? fd : -1;
}

/* 1 when fd reads EOF within a second. */
static int qxsrvt_eof(i64 fd) {
  u8 b[1];
  poll_wait_readable(fd, 1000);
  return tcpc_recv(fd, wired_mspan_of(b, sizeof b)) == 0;
}

static int qxsrvt_count(const qxsrv* q, qxsrv_phase ph) {
  int n = 0;
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    n += q->conns[i].phase == ph;
  }
  return n;
}

/* A UDP socket bound on 127.0.0.1:port, or -1. */
static i64 qxsrvt_udp(u16 port) {
  sockaddr sa;
  i64      fd = wired_udp_socket();
  wired_udp_addr(&sa, port, qxsrvt_lo4);
  if (wired_udp_bind(fd, &sa) < 0) {
    wired_udp_close(fd);
    return -1;
  }
  return fd;
}

/* srvrun state over g_srvrun_env's own (cleared) slots. */
static srvrun_state qxsrvt_state(void) {
  bytes_memset(g_srvrun_env.conns, 0, sizeof g_srvrun_env.conns);
  g_srvrun_env.dgring_n = 0; /* else the wait is forced bounded */
  conntable_init(g_srvrun_env.table, WIRED_CONNTABLE_CAP);
  return (srvrun_state){g_srvrun_env.table, g_srvrun_env.conns};
}

#endif
