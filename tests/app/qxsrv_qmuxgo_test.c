#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"
#include "qmuxgo_golden.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* qxsrv pinned to qmux-go (draft-ietf-quic-qmux-02 over RFC 9846 TLS):
 * the client bytes of qmuxgo_golden.h go into a qxsrv slot whose tlss is
 * reseeded with the capture's seed, and everything the server writes must
 * equal what it wrote to qmux-go, byte for byte. The events below are the
 * capture's server application too (tasks/qmux-peer/seeded includes this
 * file), so both runs make the same calls. */

/* The server clock in the capture and here: no timer fires. */
#define QMUXGO_T0 1000
/* Server output kept per run: the larger capture (qmuxgo_a_s2c) with
 * headroom; a longer output fails the comparison. */
#define QMUXGO_OUT_MAX (4u << 10)
/* What the events keep of received stream data and datagrams. */
#define QMUXGO_GOT_MAX 64
/* The CONNECTION_CLOSE (0x1d) code the server sends on "close-me". */
#define QMUXGO_SRV_CODE 0x15

static const char qmuxgo_close_me[]   = "close-me";
static const char qmuxgo_srv_reason[] = "bye-from-wired";

/* What the server's events saw in one run. ctx is the slot. */
static struct {
  int  ready;
  int  tls_open; /* tlss state at on_ready */
  qxtp peer;     /* the client's transport parameters */
  u8   alpn[16];
  usz  alpn_n;
  int  uni_open; /* the echo uni stream is open */
  u64  uni_to;
  int  send_fail;           /* echo writes refused */
  u8   got[QMUXGO_GOT_MAX]; /* stream data, in arrival order */
  usz  got_n;
  u8   dg[QMUXGO_GOT_MAX]; /* datagram payloads */
  usz  dg_n;
  int  dg_ok; /* echo datagrams written */
  int  resets;
  u64  reset_sid;
  u64  reset_code;
  u64  reset_rel; /* Reliable Size at on_reset */
  u64  pings;     /* QX_PING requests seen, at on_close */
  int  closes;
  int  cause;
  u64  code;
  int  eof;
  usz  out_n;
  u8   out[QMUXGO_OUT_MAX];
} qmuxgo_log;

static void qmuxgo_keep(u8* buf, usz* n, wired_span d) {
  if (*n + d.n <= QMUXGO_GOT_MAX) {
    bytes_memcpy(buf + *n, d.p, d.n);
    *n += d.n;
  }
}

static void qmuxgo_send(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  qmuxgo_log.send_fail += !qxsrv_send(c, sid, d, fin);
}

/* A client uni stream is echoed on one server uni stream. */
static void qmuxgo_uni(qxsrv_conn* c, wired_span d, int fin) {
  if (!qmuxgo_log.uni_open) {
    qmuxgo_log.uni_to   = (u64)qxconn_open(&c->qx, 0);
    qmuxgo_log.uni_open = 1;
  }
  qmuxgo_send(c, qmuxgo_log.uni_to, d, fin);
}

static int qmuxgo_is_close(wired_span d) {
  return bytes_span_eq(
      d, wired_span_of((const u8*)qmuxgo_close_me, sizeof qmuxgo_close_me - 1));
}

/* Bidi data is echoed on its stream, uni data on a server uni stream;
 * "close-me" closes the connection instead (draft-ietf-quic-qmux-02 7.2). */
static void qmuxgo_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn* c = ctx;
  qmuxgo_keep(qmuxgo_log.got, &qmuxgo_log.got_n, d);
  if (qmuxgo_is_close(d)) {
    qxsrv_close(
        c, QMUXGO_SRV_CODE,
        wired_span_of(
            (const u8*)qmuxgo_srv_reason, sizeof qmuxgo_srv_reason - 1));
    return;
  }
  if (sid & 2) {
    qmuxgo_uni(c, d, fin);
    return;
  }
  qmuxgo_send(c, sid, d, fin);
}

static int qmuxgo_is_strm(const qxconn_strm* s, u64 sid) {
  return s->used && s->id == sid;
}

/* The Reliable Size the peer's reset carried (0 for RESET_STREAM). */
static u64 qmuxgo_rel(const qxconn* q, u64 sid) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (qmuxgo_is_strm(&q->strm[i], sid)) {
      return q->strm[i].rx_rel;
    }
  }
  return 0;
}

static void qmuxgo_reset(void* ctx, u64 sid, u64 code) {
  qxsrv_conn* c = ctx;
  qmuxgo_log.resets++;
  qmuxgo_log.reset_sid  = sid;
  qmuxgo_log.reset_code = code;
  qmuxgo_log.reset_rel  = qmuxgo_rel(&c->qx, sid);
}

static void qmuxgo_stop(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}

/* A datagram is echoed. */
static void qmuxgo_dgram(void* ctx, wired_span d) {
  qxsrv_conn* c = ctx;
  qmuxgo_keep(qmuxgo_log.dg, &qmuxgo_log.dg_n, d);
  qmuxgo_log.dg_ok += qxsrv_wt_dgram(&c->sess, d);
}

static void qmuxgo_ready(void* ctx) {
  qxsrv_conn* c = ctx;
  wired_span  a = tlss_alpn(&c->tls);
  qmuxgo_log.ready++;
  qmuxgo_log.tls_open = c->tls.state == TLSS_OPEN;
  qmuxgo_log.peer     = c->qx.peer;
  qmuxgo_log.alpn_n   = (usz)u64_min(a.n, sizeof qmuxgo_log.alpn);
  bytes_memcpy(qmuxgo_log.alpn, a.p, qmuxgo_log.alpn_n);
}

static void qmuxgo_closed(void* ctx, int cause, u64 code, wired_span r) {
  qxsrv_conn* c = ctx;
  (void)r;
  qmuxgo_log.closes++;
  qmuxgo_log.cause = cause;
  qmuxgo_log.code  = code;
  qmuxgo_log.pings = c->qx.ping_rx_next;
}

static const qxconn_ev qmuxgo_ev = {
    qmuxgo_stream, qmuxgo_reset, qmuxgo_stop,
    qmuxgo_dgram,  qmuxgo_ready, qmuxgo_closed,
};

static int qmuxgo_untouched(const tlss* t) {
  return t->stage == TLSS_ST_CH && t->rx_len == 0;
}

static int qmuxgo_fresh(const qxsrv_conn* c) {
  return c->phase == QXSRV_TLS && qmuxgo_untouched(&c->tls);
}

/* Give every slot that has not read a byte yet the capture's tlss seed
 * (ServerHello.random, then the x25519 key); idempotent. */
static void qmuxgo_reseed(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qmuxgo_fresh(&q->conns[i])) {
      tlss_init_seeded(&q->conns[i].tls, &q->tls, qmuxgo_seed);
    }
  }
}

/* A started TCP side with the events above, the log cleared. */
static qxsrv* qmuxgo_up(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qmuxgo_log, 0, sizeof qmuxgo_log);
  if (q) {
    qxsrv_set_conn_ev(q, &qmuxgo_ev);
  }
  qxsrvt_q = q;
  return q;
}

/* ---- Replay: the client bytes in, the server bytes out. ---- */

static i64 qmuxgo_fd;

static int qmuxgo_accepted(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_TLS) == 1;
}

/* Send what is left of c2s; once all of it is out, half-close as the
 * capture's relay did when qmux-go closed its side. */
static void qmuxgo_push(wired_span c2s, usz* sent) {
  i64 n;
  if (*sent == c2s.n) {
    return;
  }
  n = tcpc_send(qmuxgo_fd, wired_span_of(c2s.p + *sent, c2s.n - *sent));
  *sent += (usz)(n > 0 ? n : 0);
  if (*sent == c2s.n) {
    tcpl_shutdown_wr(qmuxgo_fd);
  }
}

static void qmuxgo_pull(void) {
  i64 n = tcpc_recv(
      qmuxgo_fd, wired_mspan_of(
                     qmuxgo_log.out + qmuxgo_log.out_n,
                     QMUXGO_OUT_MAX - qmuxgo_log.out_n));
  qmuxgo_log.out_n += (usz)(n > 0 ? n : 0);
  qmuxgo_log.eof = n == 0;
}

/* Server steps until it closed the connection (EOF) or QXSRVT_WAIT_MS. */
static void qmuxgo_pump(qxsrv* q, wired_span c2s) {
  u64 end  = clock_mono_ms() + QXSRVT_WAIT_MS;
  usz sent = 0;
  while (!qmuxgo_log.eof && clock_mono_ms() < end) {
    qxsrv_step(q, &qxsrvt_cfg, QMUXGO_T0);
    qmuxgo_push(c2s, &sent);
    qmuxgo_pull();
  }
}

static int qmuxgo_drive(qxsrv* q, wired_span c2s) {
  qmuxgo_fd = qxsrvt_connect();
  if (!qxsrvt_until(q, QMUXGO_T0, 0, qmuxgo_accepted)) {
    return 0;
  }
  qmuxgo_reseed(q);
  qmuxgo_pump(q, c2s);
  return qmuxgo_log.eof;
}

/* Replay one captured connection; 1 when the server ended it and wrote
 * exactly s2c. */
static int qmuxgo_replay(const u8* c2s, usz c2s_n, const u8* s2c, usz s2c_n) {
  qxsrv* q  = qmuxgo_up();
  int    ok = q && qmuxgo_drive(q, wired_span_of(c2s, c2s_n));
  if (qmuxgo_fd > 0) {
    tcpc_close(qmuxgo_fd);
  }
  qmuxgo_fd = -1;
  qxsrvt_stop();
  return ok && bytes_span_eq(
                   wired_span_of(qmuxgo_log.out, qmuxgo_log.out_n),
                   wired_span_of(s2c, s2c_n));
}

/* Connection A: TP, uni, bidi, datagram, RESET_STREAM_AT, QX_PING, then
 * qmux-go's CONNECTION_CLOSE (0x1d). */
static int qmuxgo_run_a(void) {
  return qmuxgo_replay(
      qmuxgo_a_c2s, sizeof qmuxgo_a_c2s, qmuxgo_a_s2c, sizeof qmuxgo_a_s2c);
}

/* Connection B: TP, then "close-me" and the server's close. */
static int qmuxgo_run_b(void) {
  return qmuxgo_replay(
      qmuxgo_b_c2s, sizeof qmuxgo_b_c2s, qmuxgo_b_s2c, sizeof qmuxgo_b_s2c);
}

/* RFC 9846 4 / RFC 7301 3.2: qmux-go's ClientHello (Go crypto/tls) gets
 * the server flight the capture has, and moqt-22qx is selected. */
static void test_qmuxgo_tls_handshake_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(qmuxgo_log.ready == 1);
  CHECK(qmuxgo_log.tls_open);
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxgo_log.alpn, qmuxgo_log.alpn_n), "moqt-22qx"));
}

/* draft-ietf-quic-qmux-02 5: qmux-go's QX_TRANSPORT_PARAMETERS are its
 * DefaultConfig plus the capture's EnableDatagrams (1200) and
 * EnableStreamResetPartialDelivery; max_record_size left at 16382. */
static void test_qmuxgo_tp_parsed(void) {
  const qxtp* p = &qmuxgo_log.peer;
  CHECK(qmuxgo_run_a());
  CHECK(p->max_idle_timeout_ms == 30000);
  CHECK(p->initial_max_data == 1048576);
  CHECK(p->initial_max_stream_data_bidi_local == 524288);
  CHECK(p->initial_max_stream_data_bidi_remote == 524288);
  CHECK(p->initial_max_stream_data_uni == 524288);
  CHECK(p->initial_max_streams_bidi == 100);
  CHECK(p->initial_max_streams_uni == 100);
  CHECK(p->max_record_size == 16382);
  CHECK(p->max_datagram_frame_size == 1200);
  CHECK(p->reset_stream_at);
}

/* draft-ietf-quic-qmux-02 4.1: uni and bidi STREAM data in order, each
 * echoed (the server uni stream 3, the bidi stream 0). */
static void test_qmuxgo_stream_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxgo_log.got, qmuxgo_log.got_n),
      "uni-hellobidi-helloreliable-part"));
  CHECK(qmuxgo_log.uni_to == 3);
  CHECK(qmuxgo_log.send_fail == 0);
}

/* RFC 9221 via draft-ietf-quic-qmux-02 5: one DATAGRAM each way. */
static void test_qmuxgo_datagram_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxgo_log.dg, qmuxgo_log.dg_n), "dgram-hello"));
  CHECK(qmuxgo_log.dg_ok == 1);
}

/* draft-ietf-quic-reliable-stream-reset-11 4: qmux-go's RESET_STREAM_AT
 * on bidi stream 4 is signalled once its 13 reliable bytes are in. */
static void test_qmuxgo_reset_stream_at_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(qmuxgo_log.resets == 1);
  CHECK(qmuxgo_log.reset_sid == 4);
  CHECK(qmuxgo_log.reset_code == 7);
  CHECK(qmuxgo_log.reset_rel == 13);
}

/* draft-ietf-quic-qmux-02 6.2: qmux-go's keep-alive QX_PINGs are taken
 * and answered (the answers are in the compared server bytes). */
static void test_qmuxgo_ping_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(qmuxgo_log.pings == 3);
}

/* draft-ietf-quic-qmux-02 7.2/7.3: qmux-go's application CONNECTION_CLOSE
 * ends connection A; the server's own ends connection B. */
static void test_qmuxgo_close_replay(void) {
  CHECK(qmuxgo_run_a());
  CHECK(qmuxgo_log.closes == 1);
  CHECK(qmuxgo_log.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qmuxgo_log.code == 0x2a);
  CHECK(qmuxgo_run_b());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxgo_log.got, qmuxgo_log.got_n), qmuxgo_close_me));
  CHECK(qmuxgo_log.closes == 1);
  CHECK(qmuxgo_log.cause == QXCONN_CAUSE_LOCAL);
  CHECK(qmuxgo_log.code == QMUXGO_SRV_CODE);
}

void test_qxsrv_qmuxgo(void) {
  test_qmuxgo_tls_handshake_replay();
  test_qmuxgo_tp_parsed();
  test_qmuxgo_stream_replay();
  test_qmuxgo_datagram_replay();
  test_qmuxgo_reset_stream_at_replay();
  test_qmuxgo_ping_replay();
  test_qmuxgo_close_replay();
}
