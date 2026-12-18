#include "app/moqt/qraw/moqrawio.h"
#include "app/qxsrv_fixture.h"

/* qxsrv connection I/O: TLS records in and out of a QMux connection,
 * close/drain, idle and process shutdown (draft-ietf-quic-qmux-02 3, 4.2,
 * 7, 12.2; RFC 9846 6.1), against a tlsc + qxconn client over loopback. */

#define QXSCT_T0 1000
/* setsockopt(2) names (Linux uapi asm-generic/socket.h). */
#define QXSCT_SO_SNDBUF 7
#define QXSCT_SO_LINGER 13

/* What the server's events saw. ctx is the slot. */
static struct {
  int closes;
  int cause;
  u64 code;
  int hold; /* hold every client uni stream's credit */
  u64 held_sid;
} qxsct_log;

/* Bidi data is echoed back; a uni stream is held when asked. */
static void qxsct_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn* c = ctx;
  if ((sid & 2) == 0) {
    qxsrv_send(c, sid, d, fin);
    return;
  }
  if (qxsct_log.hold) {
    qxconn_hold(&c->qx, sid, 1);
    qxsct_log.held_sid = sid;
  }
}

static void qxsct_code(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}

static void qxsct_dgram(void* ctx, wired_span d) { (void)ctx, (void)d; }

static void qxsct_ready(void* ctx) { (void)ctx; }

static void qxsct_close(void* ctx, int cause, u64 code, wired_span r) {
  (void)ctx, (void)r;
  qxsct_log.closes++;
  qxsct_log.cause = cause;
  qxsct_log.code  = code;
}

static const qxconn_ev qxsct_ev = {
    qxsct_stream, qxsct_code, qxsct_code, qxsct_dgram, qxsct_ready, qxsct_close,
};

/* A started TCP side with the echo events and an open QMux client at
 * QXSCT_T0; 0 when any of it failed. */
static qxsrv* qxsct_up(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsct_log, 0, sizeof qxsct_log);
  if (!q) {
    return 0;
  }
  qxsrv_set_conn_ev(q, &qxsct_ev);
  return qxsrvt_open(q, QXSCT_T0) ? q : 0;
}

static int qxsct_got_abc(void) {
  return qxsrvt_cl.got_n == 3 && qxsrvt_cl.fins == 1;
}

static void test_qxsrv_conn_echo_stream(void) {
  qxsrv* q = qxsct_up();
  i64    sid;
  CHECK(q != 0);
  if (!q) {
    qxsrvt_end();
    return;
  }
  sid = qxconn_open(&qxsrvt_cl.qx, 1);
  CHECK(sid >= 0);
  CHECK(qxsrvt_cl_stream_send((u64)sid, wired_span_of((const u8*)"abc", 3), 1));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_got_abc));
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, qxsrvt_cl.got_n),
      wired_span_of((const u8*)"abc", 3)));
  qxsrvt_end();
}

static int qxsct_srv_closed(void) { return qxsct_log.closes == 1; }

/* 7.4: EOF without close_notify is a transport loss. */
static void test_qxsrv_eof_without_close_notify_abrupt(void) {
  qxsrv* q = qxsct_up();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  tcpc_close(qxsrvt_cl.fd);
  qxsrvt_cl.fd = -1;
  CHECK(qxsrvt_until(q, QXSCT_T0, 0, qxsct_srv_closed));
  CHECK(qxsct_log.cause == QXCONN_CAUSE_ABRUPT);
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  CHECK(q->pending == 0);
  qxsrvt_end();
}

static int qxsct_cl_eof(void) { return qxsrvt_cl.eof; }

static int qxsct_all_free(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_FREE) == QXSRV_MAX_CONNS;
}

/* 7.2: CONNECTION_CLOSE, then close_notify, then FIN; the slot drains
 * until the client shuts its side. */
static void test_qxsrv_close_sequence(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c = qxsrvt_slot(q);
  CHECK(qxsrv_close(c, 7, wired_span_of((const u8*)"bye", 3)));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(c->phase == QXSRV_DRAIN);
  CHECK(qxsct_log.cause == QXCONN_CAUSE_LOCAL);
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_cl_eof));
  CHECK(qxsrvt_cl.closed_at != 0 && qxsrvt_cl.code == 7);
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsrvt_cl.closed_at < qxsrvt_cl.tlsclosed_at);
  CHECK(qxsrvt_cl.tlsclosed_at < qxsrvt_cl.eof_at);
  CHECK(qxsrvt_until(q, QXSCT_T0, 0, qxsct_all_free));
  qxsrvt_end();
}

/* A client that never closes: the drain ends at QXSRV_DRAIN_MS. */
static void test_qxsrv_drain_bounded(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c = qxsrvt_slot(q);
  CHECK(qxsrv_close(c, 0, wired_span_of(0, 0)));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0 + QXSRV_DRAIN_MS - 1);
  CHECK(c->phase == QXSRV_DRAIN);
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0 + QXSRV_DRAIN_MS + 1);
  CHECK(c->phase == QXSRV_FREE);
  qxsrvt_end();
}

static int qxsct_cl_closed(void) { return qxsrvt_cl.closed_at != 0; }

/* 4.2: no client QX_TRANSPORT_PARAMETERS: PROTOCOL_VIOLATION after the
 * first-frame timeout; the slot counts as pending until then. */
static void test_qxsrv_first_frame_timeout(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsct_log, 0, sizeof qxsct_log);
  if (!q) {
    CHECK(0);
    return;
  }
  qxsrv_set_conn_ev(q, &qxsct_ev);
  CHECK(qxsrvt_open_tp(q, QXSCT_T0, 1));
  CHECK(q->pending == 1);
  qxsrvt_rounds(q, QXSCT_T0 + QXSRV_TP_TIMEOUT_MS - 1, TLSC_RX_CAP, 4);
  CHECK(qxsrvt_cl.closed_at == 0);
  CHECK(qxsrvt_until(
      q, QXSCT_T0 + QXSRV_TP_TIMEOUT_MS + 1, TLSC_RX_CAP, qxsct_cl_closed));
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  qxsrvt_end();
}

static int qxsct_accepted(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_TLS) == 1;
}

/* 4.2 with the handshake deadline: the first-frame timeout counts from
 * accept, so a ClientHello sent late cannot stretch a silent slot's life
 * past QXSRV_TP_TIMEOUT_MS. */
static void test_qxsrv_tp_deadline_from_accept(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsct_log, 0, sizeof qxsct_log);
  if (!q) {
    CHECK(0);
    return;
  }
  qxsrv_set_conn_ev(q, &qxsct_ev);
  qxsrvt_q = q;
  CHECK(qxsrvt_cl_new(q, QXSCT_T0, 1));
  for (int i = 0; i < 100 && !qxsct_accepted(); i++) {
    qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0); /* accept only: CH not sent yet */
  }
  CHECK(qxsct_accepted());
  CHECK(qxsrvt_until(q, QXSCT_T0 + 9000, TLSC_RX_CAP, qxsrvt_cl_is_ready));
  qxsrvt_rounds(q, QXSCT_T0 + QXSRV_TP_TIMEOUT_MS - 1, TLSC_RX_CAP, 4);
  CHECK(qxsrvt_cl.closed_at == 0);
  CHECK(qxsrvt_until(
      q, QXSCT_T0 + QXSRV_TP_TIMEOUT_MS + 1, TLSC_RX_CAP, qxsct_cl_closed));
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  CHECK(qxsrvt_count(q, QXSRV_QMUX) == 0);
  qxsrvt_end();
}

/* Idle timeout the idle tests advertise. */
#define QXSCT_IDLE_MS 10000

static qxsrv* qxsct_up_idle(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsct_log, 0, sizeof qxsct_log);
  if (!q) {
    return 0;
  }
  q->local.max_idle_timeout_ms = QXSCT_IDLE_MS;
  qxsrv_set_conn_ev(q, &qxsct_ev);
  return qxsrvt_open(q, QXSCT_T0) ? q : 0;
}

/* 7.1: a record completely written restarts the idle timer. */
static void test_qxsrv_idle_restart_on_write(void) {
  qxsrv*      q = qxsct_up_idle();
  qxsrv_conn* c;
  i64         sid;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c   = qxsrvt_slot(q);
  sid = qxconn_open(&c->qx, 0);
  CHECK(sid >= 0);
  CHECK(qxsrv_send(c, (u64)sid, wired_span_of((const u8*)"x", 1), 0));
  qxsrvt_rounds(q, QXSCT_T0 + 6000, TLSC_RX_CAP, 2);
  CHECK(qxsrv_send(c, (u64)sid, wired_span_of((const u8*)"y", 1), 0));
  qxsrvt_rounds(q, QXSCT_T0 + 12000, TLSC_RX_CAP, 2);
  qxsrvt_rounds(q, QXSCT_T0 + 15000, TLSC_RX_CAP, 2);
  CHECK(c->phase == QXSRV_QMUX);
  CHECK(qxsrvt_cl.got_n == 2);
  qxsrvt_end();
}

static int qxsct_cl_eof_or_closed(void) {
  return qxsrvt_cl.eof || qxsrvt_cl.closed_at;
}

/* 7.2: idle expiry sends no frame, only close_notify, then FIN. */
static void test_qxsrv_idle_expiry_close_notify(void) {
  qxsrv* q = qxsct_up_idle();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  qxsrvt_rounds(q, QXSCT_T0 + QXSCT_IDLE_MS, TLSC_RX_CAP, 2);
  CHECK(qxsrvt_cl.tlsclosed_at == 0);
  CHECK(qxsrvt_until(
      q, QXSCT_T0 + QXSCT_IDLE_MS + 1, TLSC_RX_CAP, qxsct_cl_eof_or_closed));
  CHECK(qxsrvt_cl.closed_at == 0);
  CHECK(qxsrvt_cl.tlsclosed_at != 0);
  CHECK(qxsrvt_cl.tlsclosed_at < qxsrvt_cl.eof_at);
  CHECK(qxsct_log.cause == QXCONN_CAUSE_IDLE);
  qxsrvt_end();
}

static void qxsct_sndbuf(i64 fd, int v) {
  wired_arch_setsockopt(fd, WIRED_SOL_SOCKET, QXSCT_SO_SNDBUF, &v, sizeof v);
}

static u8 qxsct_src[QXSRVT_GOT_MAX];

static void qxsct_fill(usz n) {
  for (usz i = 0; i < n; i++) {
    qxsct_src[i] = (u8)(i * 7 + (i >> 9));
  }
}

/* Short writes and EAGAIN in the middle of a TLS record: the client's
 * stream equals the input exactly. */
static void test_qxsrv_partial_write_resumes(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  i64         sid;
  int         k   = 0;
  u64         end = clock_mono_ms() + QXSRVT_WAIT_MS;
  usz         all = 3 * MOQRAWIO_STAGE_BUF;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c = qxsrvt_slot(q);
  qxsct_sndbuf(c->fd, 4096);
  sid = qxconn_open(&c->qx, 0);
  qxsct_fill(all);
  while (qxsrvt_cl.got_n < all && clock_mono_ms() < end) {
    if (k < 3 &&
        qxsrv_send(
            c, (u64)sid,
            wired_span_of(
                qxsct_src + (usz)k * MOQRAWIO_STAGE_BUF, MOQRAWIO_STAGE_BUF),
            k == 2)) {
      k++;
    }
    qxsrvt_rounds(q, QXSCT_T0, 1024, 1);
  }
  CHECK(k == 3);
  CHECK(qxsrvt_cl.got_n == all && qxsrvt_cl.fins == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, qxsrvt_cl.got_n),
      wired_span_of(qxsct_src, all)));
  qxsrvt_end();
}

/* A payload above QXSRV_OP_MAX is held as a view: busy until drained,
 * pending until the socket took its last byte. */
static void test_qxsrv_large_view_drains(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  i64         sid;
  int         zero_ok = 1, seen_zero = 0;
  u64         end = clock_mono_ms() + QXSRVT_WAIT_MS;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c   = qxsrvt_slot(q);
  sid = qxconn_open(&c->qx, 0);
  qxsct_fill(QXSRVT_GOT_MAX);
  CHECK(qxsrv_send(c, (u64)sid, wired_span_of(qxsct_src, QXSRVT_GOT_MAX), 1));
  qxsrvt_rounds(q, QXSCT_T0, 16384, 1);
  CHECK(qxsrv_stream_pending(c, (u64)sid) == 1);
  CHECK(qxsrv_send(c, (u64)sid, wired_span_of((const u8*)"x", 1), 0) == 0);
  while (qxsrvt_cl.fins == 0 && clock_mono_ms() < end) {
    qxsrvt_rounds(q, QXSCT_T0, 16384, 1);
    if (!seen_zero && !qxsrv_stream_pending(c, (u64)sid)) {
      seen_zero = 1;
      zero_ok =
          c->views[0].off == c->views[0].len && c->tx_sent >= c->views[0].end;
    }
  }
  CHECK(seen_zero && zero_ok);
  CHECK(qxsrvt_cl.got_n == QXSRVT_GOT_MAX && qxsrvt_cl.fins == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, qxsrvt_cl.got_n),
      wired_span_of(qxsct_src, QXSRVT_GOT_MAX)));
  qxsrvt_end();
}

/* A held view is dropped (pending 0) once the session closes. */
static void test_qxsrv_view_dropped_on_close(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  i64         sid;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c   = qxsrvt_slot(q);
  sid = qxconn_open(&c->qx, 0);
  CHECK(qxsrv_send(c, (u64)sid, wired_span_of(qxsct_src, QXSRVT_GOT_MAX), 1));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(qxsrv_stream_pending(c, (u64)sid) == 1);
  CHECK(qxsrv_close(c, 0, wired_span_of(0, 0)));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(c->phase == QXSRV_DRAIN);
  CHECK(qxsrv_stream_pending(c, (u64)sid) == 0);
  qxsrvt_end();
}

/* Half a ClientHello, then a reset: freed on the next step, no SIGPIPE. */
static void test_qxsrv_peer_reset_mid_handshake_frees_slot(void) {
  static u8  ch[TLSC_RX_CAP];
  wired_obuf ob    = obuf_of(ch, sizeof ch);
  u32        lg[2] = {1, 0}; /* struct linger: on, 0 s */
  qxsrv*     q     = qxsrvt_start(0);
  i64        fd;
  if (!q) {
    CHECK(0);
    return;
  }
  fd = qxsrvt_connect();
  tlss_fixture_trust(
      wired_span_of(realchain_root_der, sizeof realchain_root_der));
  CHECK(tlsc_start(
      &qxsrvt_cl.tls,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of((const u8*)"example.com", 11),
          QXSRVT_NOW, wired_span_of(qxsrvt_alpn, sizeof qxsrvt_alpn)},
      &ob));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(q->pending == 1);
  CHECK(tcpc_send(fd, wired_span_of(ch, ob.len / 2)) == (i64)(ob.len / 2));
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  wired_arch_setsockopt(fd, WIRED_SOL_SOCKET, QXSCT_SO_LINGER, lg, sizeof lg);
  tcpc_close(fd);
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  CHECK(q->pending == 0);
  qxsrvt_stop();
}

/* Silent connects beyond the established session in the burst test. */
#define QXSCT_BURST 40

/* 1 when fd has read EOF (the server closed it), without waiting. */
static int qxsct_eof_now(i64 fd) {
  u8 b[1];
  return tcpc_recv(fd, wired_mspan_of(b, sizeof b)) == 0;
}

/* One established session, then 40 silent connects: 32 pending, 8 closed
 * at accept, every live fd in the poll set, and the session still works. */
static void test_qxsrv_established_survives_halfopen_burst(void) {
  static i64 burst[QXSCT_BURST];
  i64        fds[1 + QXSRV_MAX_CONNS];
  u16        ev[1 + QXSRV_MAX_CONNS];
  int        eofs = 0;
  i64        sid;
  qxsrv*     q = qxsct_up();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  for (usz i = 0; i < QXSCT_BURST; i++) {
    burst[i] = qxsrvt_connect();
  }
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  wired_arch_poll(0, 0, 20); /* the FINs of the closed ones arrive */
  for (usz i = 0; i < QXSCT_BURST; i++) {
    eofs += qxsct_eof_now(burst[i]);
  }
  CHECK(q->pending == QXSRV_PENDING_DEFAULT);
  CHECK(qxsrvt_count(q, QXSRV_TLS) == QXSRV_PENDING_DEFAULT);
  CHECK(eofs == QXSCT_BURST - QXSRV_PENDING_DEFAULT);
  CHECK(
      qxsrv_poll_set(q, fds, ev, 1 + QXSRV_MAX_CONNS) ==
      1 + 1 + QXSRV_PENDING_DEFAULT);
  sid = qxconn_open(&qxsrvt_cl.qx, 1);
  CHECK(qxsrvt_cl_stream_send((u64)sid, wired_span_of((const u8*)"abc", 3), 1));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_got_abc));
  for (usz i = 0; i < QXSCT_BURST; i++) {
    tcpc_close(burst[i]);
  }
  qxsrvt_end();
}

static int qxsct_cl_saw_close(void) {
  return qxsrvt_cl.closed_at && qxsrvt_cl.tlsclosed_at;
}

/* Shutdown: listener closed, 0x1d code 0 then close_notify, and every
 * slot freed after QXSRV_DRAIN_MS. */
static void test_qxsrv_shutdown_closes_sessions(void) {
  qxsrv* q = qxsct_up();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_cl_saw_close));
  CHECK(q->lfd == -1);
  CHECK(qxsrvt_connect() == -1);
  CHECK(qxsrvt_cl.code == 0 && qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsct_log.cause == QXCONN_CAUSE_LOCAL);
  CHECK(qxsrvt_cl.closed_at < qxsrvt_cl.tlsclosed_at);
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0 + QXSRV_DRAIN_MS);
  CHECK(qxsrvt_count(q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  CHECK(qxsrv_drained(q));
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  qxsrvt_end();
}

static qxsrv_conn* qxsct_c; /* the slot the predicates below read */

static int qxsct_limit_empties(void) {
  return qxsct_c->rec.empty == QXMON_SMALL_REC_PER_S;
}

/* 12.2: a flood of Size-0 records (never seen by qxconn) trips the small
 * record monitor: CONNECTION_CLOSE PROTOCOL_VIOLATION. */
static void test_qxsrv_empty_records_trip_monitor(void) {
  static u8 zeros[QXMON_SMALL_REC_PER_S + 1];
  qxsrv*    q = qxsct_up();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  qxsct_c = qxsrvt_slot(q);
  qxsrvt_cl_seal(wired_span_of(zeros, QXMON_SMALL_REC_PER_S));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_limit_empties));
  qxsrvt_rounds(q, QXSCT_T0, TLSC_RX_CAP, 4);
  CHECK(qxsrvt_cl.closed_at == 0); /* at the limit: still open */
  qxsrvt_cl_seal(wired_span_of(zeros, 1));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_cl_closed));
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  CHECK(qxsct_log.cause == QXCONN_CAUSE_ERROR);
  qxsrvt_end();
}

/* Bytes the client sends while the server holds the stream: past half
 * the 262 144-byte window, so credit is due. */
#define QXSCT_HELD_BYTES 140000

static int qxsct_held(void) { return qxsct_log.held_sid != 0; }

/* The server took all QXSCT_HELD_BYTES + 1 bytes of the held stream. */
static int qxsct_held_all(void) {
  return qxsct_c->qx.rx_data == QXSCT_HELD_BYTES + 1;
}

/* The release of a qxconn_hold goes out on the next step's tick, with no
 * record from the client to carry it. */
static void test_qxsrv_tick_releases_hold(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  i64         sid;
  u64         before;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c              = qxsrvt_slot(q);
  qxsct_log.hold = 1;
  sid            = qxconn_open(&qxsrvt_cl.qx, 0);
  CHECK(qxsrvt_cl_stream_send((u64)sid, wired_span_of(qxsct_src, 1), 0));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_held));
  CHECK(qxsrvt_cl_stream_send(
      (u64)sid, wired_span_of(qxsct_src, QXSCT_HELD_BYTES), 0));
  qxsct_c = c;
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_held_all));
  before = qxconn_credit(&qxsrvt_cl.qx, (u64)sid);
  CHECK(before == q->local.initial_max_stream_data_uni - QXSCT_HELD_BYTES - 1);
  CHECK(qxconn_hold(&c->qx, (u64)sid, 0));
  qxsrvt_rounds(q, QXSCT_T0, TLSC_RX_CAP, 2);
  CHECK(qxconn_credit(&qxsrvt_cl.qx, (u64)sid) > before);
  qxsrvt_end();
}

static u64 qxsct_sid;

static int qxsct_cl_got_some(void) { return qxsrvt_cl.got_n > 0; }

static int qxsct_view_gone(void) {
  return qxsrv_stream_pending(qxsct_c, qxsct_sid) == 0;
}

/* RFC 9000 3.5: the peer's STOP_SENDING resets the stream, so its held
 * view can never drain: it is dropped (pending 0, the slot free). */
static void test_qxsrv_view_dropped_on_stop_sending(void) {
  qxsrv*     q = qxsct_up();
  wired_obuf o;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  qxsct_c   = qxsrvt_slot(q);
  qxsct_sid = (u64)qxconn_open(&qxsct_c->qx, 0);
  CHECK(qxsrv_send(
      qxsct_c, qxsct_sid, wired_span_of(qxsct_src, QXSRVT_GOT_MAX), 1));
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_cl_got_some));
  o = qxsrvt_cl_pt();
  CHECK(qxconn_stop(&qxsrvt_cl.qx, qxsct_sid, 5, &o));
  qxsrvt_cl_flush_pt(&o);
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_view_gone));
  CHECK(qxsrvt_cl.got_n < QXSRVT_GOT_MAX);
  CHECK(qxsct_c->views[0].off == qxsct_c->views[0].len);
  qxsrvt_end();
}

/* Server steps with client reads only (its Finished stays queued) until
 * the client saw our transport parameters or QXSRVT_WAIT_MS passed. */
static int qxsct_ready_unfinished(qxsrv* q) {
  u64 end = clock_mono_ms() + QXSRVT_WAIT_MS;
  while (!qxsrvt_cl.ready && clock_mono_ms() < end) {
    qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
    qxsrvt_cl_read_one(TLSC_RX_CAP);
  }
  return qxsrvt_cl.ready;
}

/* 4.2: our QX_TRANSPORT_PARAMETERS go out as 0.5-RTT data right after
 * the server Finished, so the client has them before it sends its own
 * Finished; nothing reaches the server's qxconn before that Finished. */
static void test_qxsrv_tp_before_client_finished(void) {
  qxsrv* q = qxsrvt_start(0);
  if (!q) {
    CHECK(0);
    return;
  }
  bytes_memset(&qxsct_log, 0, sizeof qxsct_log);
  qxsrv_set_conn_ev(q, &qxsct_ev);
  qxsrvt_q = q;
  CHECK(qxsrvt_cl_new(q, QXSCT_T0, 0));
  qxsrvt_cl_send(); /* the ClientHello only */
  CHECK(qxsct_ready_unfinished(q));
  qxsct_c = qxsrvt_slot(q);
  CHECK(qxsct_c != 0);
  if (qxsct_c) {
    CHECK(qxsct_c->tls.state == TLSS_HANDSHAKE);
    CHECK(qxconn_state(&qxsct_c->qx) == QXCONN_ST_WAIT_TP);
  }
  qxsrvt_cl_send(); /* the client Finished, then its parameters */
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsrvt_both_ready));
  qxsrvt_end();
}

/* A session pointer resolves only with the generation it was handed out
 * with: once the slot is reused, the old (pointer, gen) is stale. */
static void test_qxsrv_conn_of_rejects_stale_gen(void) {
  qxsrv*            q = qxsct_up();
  qxsrv_conn*       c;
  wired_wt_session* s;
  u32               g;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c = qxsrvt_slot(q);
  s = &c->sess;
  g = c->sess.gen;
  CHECK(qxsrv_owns(s, g) && qxsrv_conn_of(s, g) == c);
  tcpc_close(qxsrvt_cl.fd);
  qxsrvt_cl.fd = -1;
  CHECK(qxsrvt_until(q, QXSCT_T0, 0, qxsct_all_free));
  CHECK(qxsrvt_open(q, QXSCT_T0));
  CHECK(qxsrvt_slot(q) == c && c->sess.gen != g);
  CHECK(!qxsrv_owns(s, g) && qxsrv_conn_of(s, g) == 0);
  CHECK(qxsrv_conn_of(s, c->sess.gen) == c);
  qxsrvt_end();
}

/* 7.4: the peer's close_notify with no CONNECTION_CLOSE is a clean
 * transport close, told apart from a loss (ABRUPT). */
static void test_qxsrv_peer_close_notify_cause(void) {
  qxsrv* q = qxsct_up();
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  CHECK(tlsc_close(&qxsrvt_cl.tls, &qxsrvt_cl.ob) != 0);
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_srv_closed));
  CHECK(qxsct_log.cause == QXCONN_CAUSE_TRANSPORT_CLOSE);
  qxsrvt_end();
}

/* Shutdown retries 0x1d each step until the ring takes it. */
static void test_qxsrv_shutdown_retries_close(void) {
  qxsrv*      q = qxsct_up();
  qxsrv_conn* c;
  if (!q) {
    CHECK(0);
    qxsrvt_end();
    return;
  }
  c          = qxsrvt_slot(q);
  c->tx_resv = QXSRV_TX_BUF - qxsrv_tx_queued(c); /* no room for an op */
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  qxsrv_step(q, &qxsrvt_cfg, QXSCT_T0);
  CHECK(c->phase == QXSRV_QMUX);
  c->tx_resv = 0;
  CHECK(qxsrvt_until(q, QXSCT_T0, TLSC_RX_CAP, qxsct_cl_saw_close));
  CHECK(qxsrvt_cl.code == 0);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  qxsrvt_end();
}

void test_qxsrv_conn(void) {
  test_qxsrv_conn_echo_stream();
  test_qxsrv_eof_without_close_notify_abrupt();
  test_qxsrv_close_sequence();
  test_qxsrv_drain_bounded();
  test_qxsrv_first_frame_timeout();
  test_qxsrv_tp_deadline_from_accept();
  test_qxsrv_idle_restart_on_write();
  test_qxsrv_idle_expiry_close_notify();
  test_qxsrv_partial_write_resumes();
  test_qxsrv_large_view_drains();
  test_qxsrv_view_dropped_on_close();
  test_qxsrv_peer_reset_mid_handshake_frees_slot();
  test_qxsrv_established_survives_halfopen_burst();
  test_qxsrv_shutdown_closes_sessions();
  test_qxsrv_empty_records_trip_monitor();
  test_qxsrv_tick_releases_hold();
  test_qxsrv_view_dropped_on_stop_sending();
  test_qxsrv_tp_before_client_finished();
  test_qxsrv_conn_of_rejects_stale_gen();
  test_qxsrv_peer_close_notify_cause();
  test_qxsrv_shutdown_retries_close();
}
