#ifndef TESTS_APP_QXSRV_REPLAY_H
#define TESTS_APP_QXSRV_REPLAY_H

#include "app/qxsrv_fixture.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* Seeded byte replay of a captured client against qxsrv (the qmux-go,
 * moq-go and browser pins): the client bytes go into a slot whose tlss is
 * reseeded with the capture's seed, and everything the server writes must
 * equal what it wrote in the capture, byte for byte. Each suite keeps its
 * own events, its qxsrv start/stop and its asserts. */

/* Server output kept per run: the largest capture with headroom; a longer
 * output fails the comparison. */
#define QXSRVR_OUT_MAX (8u << 10)

/** One capture's replay setup. */
typedef struct {
  const u8* seed;         /**< tlss_init_seeded seed of every slot */
  u64       t0;           /**< the server clock of the capture */
  void (*step)(qxsrv* q); /**< one server step at t0 */
} qxsrvr_cfg;

/* The run in progress. */
static struct {
  i64 fd;
  usz out_n;
  int eof;
  u8  out[QXSRVR_OUT_MAX];
} qxsrvr;

static int qxsrvr_untouched(const tlss* t) {
  return t->stage == TLSS_ST_CH && t->rx_len == 0;
}

static int qxsrvr_fresh(const qxsrv_conn* c) {
  return c->phase == QXSRV_TLS && qxsrvr_untouched(&c->tls);
}

/* Give every slot that has not read a byte yet the capture's tlss seed
 * (ServerHello.random, then the x25519 key); idempotent. */
static void qxsrvr_reseed(qxsrv* q, const u8* seed) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qxsrvr_fresh(&q->conns[i])) {
      tlss_init_seeded(&q->conns[i].tls, &q->tls, seed);
    }
  }
}

static int qxsrvr_accepted(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_TLS) == 1;
}

/* Send what is left of c2s. */
static void qxsrvr_push(wired_span c2s, usz* sent) {
  i64 n;
  if (*sent == c2s.n) {
    return;
  }
  n = tcpc_send(qxsrvr.fd, wired_span_of(c2s.p + *sent, c2s.n - *sent));
  *sent += (usz)(n > 0 ? n : 0);
}

/* Half-close once everything was sent and want server bytes are in (the
 * capture's client read the server's close before its socket went; want 0:
 * at once, as the qmux-go TCP relay did); returns the new state. */
static int qxsrvr_shut(int shut, usz sent, wired_span c2s, usz want) {
  if (shut || sent < c2s.n || qxsrvr.out_n < want) {
    return shut;
  }
  tcpl_shutdown_wr(qxsrvr.fd);
  return 1;
}

static void qxsrvr_pull(void) {
  i64 n = tcpc_recv(
      qxsrvr.fd,
      wired_mspan_of(qxsrvr.out + qxsrvr.out_n, QXSRVR_OUT_MAX - qxsrvr.out_n));
  qxsrvr.out_n += (usz)(n > 0 ? n : 0);
  qxsrvr.eof = n == 0;
}

/* Server steps until it closed the connection (EOF) or QXSRVT_WAIT_MS. */
static void qxsrvr_pump(
    const qxsrvr_cfg* cfg, qxsrv* q, wired_span c2s, usz want) {
  u64 end  = clock_mono_ms() + QXSRVT_WAIT_MS;
  usz sent = 0;
  int shut = 0;
  while (!qxsrvr.eof && clock_mono_ms() < end) {
    cfg->step(q);
    qxsrvr_push(c2s, &sent);
    qxsrvr_pull();
    shut = qxsrvr_shut(shut, sent, c2s, want);
  }
}

static int qxsrvr_drive(
    const qxsrvr_cfg* cfg, qxsrv* q, wired_span c2s, usz want) {
  qxsrvr.fd = qxsrvt_connect();
  if (!qxsrvt_until(q, cfg->t0, 0, qxsrvr_accepted)) {
    return 0;
  }
  qxsrvr_reseed(q, cfg->seed);
  qxsrvr_pump(cfg, q, c2s, want);
  return qxsrvr.eof;
}

/* Replay one captured connection on q (started by the caller, 0 when the
 * start failed; the caller stops it after); 1 when the server ended it and
 * wrote exactly s2c. */
static int qxsrvr_run(
    const qxsrvr_cfg* cfg, qxsrv* q, wired_span c2s, wired_span s2c, usz want) {
  int ok;
  qxsrvr.out_n = 0;
  qxsrvr.eof   = 0;
  qxsrvr.fd    = -1;
  ok           = q && qxsrvr_drive(cfg, q, c2s, want);
  if (qxsrvr.fd > 0) {
    tcpc_close(qxsrvr.fd);
  }
  qxsrvr.fd = -1;
  return ok && bytes_span_eq(wired_span_of(qxsrvr.out, qxsrvr.out_n), s2c);
}

/* The offset of needle in hay, or -1. */
static i64 qxsrvr_find(wired_span hay, wired_span needle) {
  for (usz i = 0; i + needle.n <= hay.n; i++) {
    if (bytes_span_eq(wired_span_of(hay.p + i, needle.n), needle)) {
      return (i64)i;
    }
  }
  return -1;
}

#endif
