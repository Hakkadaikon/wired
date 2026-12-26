#include "app/moqt/qraw/moqrawio.h"
#include "app/moqt/run/moqtrun.h"
#include "app/moqt/ver/moqver.h"
#include "app/moqt_setup_fixture.h"
#include "app/qxsrv_fixture.h"

/* The wired_server_wt_* adapter over QMux (draft-ietf-quic-qmux-02 4, 8.1):
 * a moqt-NNqx session takes the same calls a raw-QUIC session does, so
 * the MoQT hub runs over it unchanged. Loopback against the tlsc + qxconn
 * client of qxsrv_fixture.h. */

#define QXSMQ_T0 1000

static struct {
  int               sessions;
  wired_wt_session* sess;
  int               closes;
  int               data;      /* stream data and datagram deliveries */
  u64               peer_bidi; /* last client bidi the server saw */
} qxsmq_log;

static void qxsmq_session(void* ctx, wired_wt_session* s, wired_span alpn) {
  (void)ctx, (void)alpn;
  qxsmq_log.sessions++;
  qxsmq_log.sess = s;
}

static void qxsmq_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  (void)ctx, (void)s, (void)d, (void)fin;
  qxsmq_log.peer_bidi = sid;
  qxsmq_log.data++;
}

static void qxsmq_dgram(void* ctx, wired_wt_session* s, wired_span d) {
  (void)ctx, (void)s, (void)d;
  qxsmq_log.data++;
}

static void qxsmq_close(void* ctx, wired_wt_session* s) {
  (void)ctx, (void)s;
  qxsmq_log.closes++;
}

static int qxsmq_has_session(void) { return qxsmq_log.sessions == 1; }

/* A started TCP side with logging callbacks (raw_on_session set unless
 * silent) and a client whose session reached the app. */
static qxsrv* qxsmq_up_cb(int silent) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsmq_log, 0, sizeof qxsmq_log);
  if (!q) {
    return 0;
  }
  qxsrvt_cfg.wt_on_stream_data   = qxsmq_data;
  qxsrvt_cfg.wt_on_session_close = qxsmq_close;
  qxsrvt_cfg.wt_on_datagram      = qxsmq_dgram;
  g_srvrun_env.raw_on_session    = silent ? 0 : qxsmq_session;
  if (!qxsrvt_open(q, QXSMQ_T0)) {
    return 0;
  }
  return silent || qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_has_session)
             ? q
             : 0;
}

static qxsrv* qxsmq_up(void) { return qxsmq_up_cb(0); }

/* Stop first: the stop's session closes still reach the callbacks. */
static void qxsmq_end(void) {
  qxsrvt_end();
  g_srvrun_env.raw_on_session = 0;
  qxsrvt_cfg                  = (srvrun_cfg){0};
}

static usz qxsmq_want; /* bytes qxsmq_got_want waits for */

static int qxsmq_got_want(void) { return qxsrvt_cl.got_n >= qxsmq_want; }

static int qxsmq_wait_got(qxsrv* q, usz n) {
  qxsmq_want = n;
  return qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_got_want);
}

static const u8 qxsmq_x[] = {'x'};

static void test_qxsrv_wt_dispatch_owned(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  i64               sid;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  sid = wired_server_wt_open_uni(s, wired_span_of(qxsmq_x, 1));
  CHECK(sid >= 0 && (sid & 3) == 3);
  CHECK(qxsmq_wait_got(q, 1));
  CHECK(qxsrvt_cl.got[0] == 'x' && qxsrvt_cl.fins == 1);
  CHECK(qxsrvt_cl.last_sid == (u64)sid);
  CHECK(wired_server_session_is_raw(s) == 1);
  CHECK(wired_server_wt_aux(s) == 0);
  qxsmq_end();
}

/* A session the app was never told about (no raw_on_session) is not
 * established: no op reaches it and its end fires no close callback. */
static void test_qxsrv_wt_unannounced_session(void) {
  qxsrv*      q = qxsmq_up_cb(1);
  qxsrv_conn* c = q ? qxsrvt_slot(q) : 0;
  CHECK(c != 0);
  if (!c) {
    qxsmq_end();
    return;
  }
  CHECK(c->sess.state != WIRED_WT_ESTABLISHED);
  CHECK(wired_server_session_is_raw(&c->sess) == 0);
  CHECK(qxsrv_close(c, 0, wired_span_of(0, 0)));
  qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 4);
  CHECK(qxsmq_log.closes == 0);
  qxsmq_end();
}

static int qxsmq_cl_dgram(void) {
  wired_obuf o = qxsrvt_cl_pt();
  int ok = qxconn_send_dgram(&qxsrvt_cl.qx, wired_span_of(qxsmq_x, 1), &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

/* Stream data and a datagram from the client; the deliveries the app saw
 * (-1 when the session did not come up). */
/* The server's connection took the client's stream byte. */
static int qxsmq_srv_got(void) {
  qxsrv_conn* c = qxsrvt_slot(qxsrvt_q);
  return c && c->qx.rx_data >= 1;
}

/* Stream data and a datagram (in the same TLS record) from the client;
 * the deliveries the app saw once the server read them (-1 when the
 * session did not come up). */
static int qxsmq_data_seen(int silent) {
  qxsrv* q = qxsmq_up_cb(silent);
  int    n = -1;
  if (q && qxconn_open(&qxsrvt_cl.qx, 1) == 0 &&
      qxsrvt_cl_stream_send(0, wired_span_of(qxsmq_x, 1), 0) &&
      qxsmq_cl_dgram() &&
      qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_srv_got)) {
    qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 2);
    n = qxsmq_log.data;
  }
  qxsmq_end();
  return n;
}

/* Stream data and datagrams reach the app only for a session it was told
 * about. */
static void test_qxsrv_wt_unannounced_no_data(void) {
  CHECK(qxsmq_data_seen(0) == 2);
  CHECK(qxsmq_data_seen(1) == 0);
}

/* Closing a session already draining reports success, as on QUIC. */
static void test_qxsrv_wt_close_in_drain(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  CHECK(wired_server_wt_close_session(s, 0, wired_span_of(0, 0)) == 1);
  qxsrv_step(q, &qxsrvt_cfg, QXSMQ_T0);
  CHECK(qxsrvt_slot(q) && qxsrvt_slot(q)->phase == QXSRV_DRAIN);
  CHECK(wired_server_wt_close_session(s, 0, wired_span_of(0, 0)) == 1);
  qxsmq_end();
}

static int qxsmq_slot_free(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_FREE) == QXSRV_MAX_CONNS;
}

/* A raw pointer carries no generation: the dispatcher reads the session's
 * own. A freed slot (gen wiped to 0) takes no op, and wired_wt_ref_get
 * refuses a reference to a slot reused by another connection. */
static void test_qxsrv_wt_stale_session(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  wired_wt_ref      old;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  old = wired_wt_ref_of(s);
  CHECK(wired_wt_ref_get(old) == s);
  g_srvrun_env.qx = 0; /* an env that does not run this TCP side */
  CHECK(wired_wt_ref_get(old) == 0);
  g_srvrun_env.qx = q;
  CHECK(wired_wt_ref_get(old) == s);
  tcpc_close(qxsrvt_cl.fd);
  qxsrvt_cl.fd = -1;
  CHECK(qxsrvt_until(q, QXSMQ_T0, 0, qxsmq_slot_free));
  CHECK(qxsmq_log.closes == 1);
  CHECK(wired_wt_ref_get(old) == 0);
  CHECK(wired_server_wt_open_uni(s, wired_span_of(qxsmq_x, 1)) < 0);
  CHECK(wired_server_session_is_raw(s) == 0);
  qxsmq_log.sessions = 0;
  CHECK(qxsrvt_open(q, QXSMQ_T0));
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_has_session));
  CHECK(qxsmq_log.sess == s); /* the same slot, reused */
  CHECK(wired_wt_ref_get(old) == 0);
  CHECK(wired_wt_ref_get(wired_wt_ref_of(s)) == s);
  qxsmq_end();
}

/* wt_usage.sessions counts each QMux session the app was told about. */
static void test_qxsrv_wt_usage_counts(void) {
  wired_srvrun_wt_usage before;
  wired_srvrun_wt_usage after;
  qxsrv*                q;
  wired_srvrun_env_wt_usage(&g_srvrun_env, &before);
  q = qxsmq_up();
  CHECK(q != 0);
  wired_srvrun_env_wt_usage(&g_srvrun_env, &after);
  CHECK(after.sessions == before.sessions + 1);
  qxsmq_end();
}

/* The documented results of the ops QMux has no counterpart for. */
static void test_qxsrv_wt_unrouted_documented(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  wired_wt_sched    k = {.urgency = 3};
  u8                ex[16];
  i64               sid;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  sid = wired_server_wt_open_uni_stream(s, wired_span_of(qxsmq_x, 1));
  CHECK(sid >= 0);
  CHECK(wired_server_wt_drain_session(s) == 1);
  CHECK(s->state == WIRED_WT_ESTABLISHED);
  CHECK(
      wired_server_wt_exporter(
          s, wired_span_of((const u8*)"l", 1), wired_span_of(0, 0),
          wired_mspan_of(ex, sizeof ex)) == 0);
  CHECK(wired_server_wt_est_kbps(s) == 0);
  CHECK(wired_server_wt_min_rtt_ms(s) == 0);
  CHECK(wired_server_wt_stream_priority(s, (u64)sid, 2) == 1);
  CHECK(wired_server_wt_stream_schedule(s, (u64)sid, &k) == 1);
  CHECK(wired_server_wt_stream_inflight(s, (u64)sid) == 0);
  qxsmq_end();
}

static int qxsmq_peer_bidi(void) { return qxsmq_log.peer_bidi == 0 + 4; }

/* open_bidi, stream_reply, send_datagram_prio and stream_reply_open each
 * reach the client. */
static void test_qxsrv_wt_routed_ops(void) {
  qxsrv*            q    = qxsmq_up();
  wired_wt_session* s    = qxsmq_log.sess;
  static const u8   ab[] = {'a', 'b'};
  i64               b0;
  i64               b1;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  CHECK(wired_server_wt_open_bidi(s, wired_span_of(ab, 2)) == 1); /* sid */
  CHECK(qxsmq_wait_got(q, 2));
  CHECK(qxsrvt_cl.last_sid == 1 && qxsrvt_cl.fins == 1);
  b0 = qxconn_open(&qxsrvt_cl.qx, 1);
  b1 = qxconn_open(&qxsrvt_cl.qx, 1);
  CHECK(b0 == 0 && b1 == 4);
  CHECK(qxsrvt_cl_stream_send(0, wired_span_of(ab, 1), 0));
  CHECK(qxsrvt_cl_stream_send(4, wired_span_of(ab, 1), 0));
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_peer_bidi));
  CHECK(wired_server_wt_stream_reply(s, 0, wired_span_of(ab, 2)) == 1);
  CHECK(qxsmq_wait_got(q, 4));
  CHECK(qxsrvt_cl.last_sid == 0 && qxsrvt_cl.fins == 2);
  CHECK(wired_server_wt_stream_reply_open(s, 4, wired_span_of(ab, 2)) == 1);
  CHECK(qxsmq_wait_got(q, 6));
  CHECK(qxsrvt_cl.last_sid == 4 && qxsrvt_cl.fins == 2);
  CHECK(wired_server_wt_stream_fin(s, 4) == 1);
  CHECK(wired_server_wt_send_datagram_prio(s, wired_span_of(ab, 2), 0) == 1);
  qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 8);
  CHECK(qxsrvt_cl.dgrams == 1 && qxsrvt_cl.fins == 3);
  qxsmq_end();
}

static int qxsmq_deliveries; /* client on_stream calls */

static void qxsmq_count_stream(u64 sid, wired_span d, int fin) {
  (void)sid, (void)d, (void)fin;
  qxsmq_deliveries++;
}

/* srvrun.h: stream_send's payload must be non-empty, FIN or not; the
 * refusal puts nothing on the wire. */
static void test_qxsrv_wt_send_empty_refused(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  i64               sid;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  sid = wired_server_wt_open_uni_stream(s, wired_span_of(qxsmq_x, 1));
  CHECK(sid >= 0 && qxsmq_wait_got(q, 1));
  qxsmq_deliveries      = 0;
  qxsrvt_cl_stream_hook = qxsmq_count_stream;
  CHECK(wired_server_wt_stream_send(s, (u64)sid, wired_span_of(0, 0), 0) < 0);
  qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 8);
  CHECK(qxsmq_deliveries == 0);
  qxsrvt_cl_stream_hook = 0;
  qxsmq_end();
}

/* The chat live path: a CHATLIVE_FRAG_MAX fragment through open_uni is a
 * held view; inflight is 1 while it drains and 0 after the last byte. */
static u8 qxsmq_frag[QXSRVT_GOT_MAX];

static int qxsmq_inflight_seen;

static void test_qxsrv_chatlive_over_qmux(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  i64               sid;
  u64               end = clock_mono_ms() + QXSRVT_WAIT_MS;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  for (usz i = 0; i < sizeof qxsmq_frag; i++) {
    qxsmq_frag[i] = (u8)(i * 7 + 1);
  }
  sid =
      wired_server_wt_open_uni(s, wired_span_of(qxsmq_frag, sizeof qxsmq_frag));
  CHECK(sid >= 0);
  qxsmq_inflight_seen = wired_server_wt_stream_inflight(s, (u64)sid);
  CHECK(wired_server_wt_stream_unsent(s, (u64)sid) >= sizeof qxsmq_frag);
  u64 before = wired_server_wt_bytes_sent(s);
  while (wired_server_wt_stream_inflight(s, (u64)sid) &&
         clock_mono_ms() < end) {
    qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 1);
  }
  CHECK(qxsmq_inflight_seen == 1);
  CHECK(wired_server_wt_stream_inflight(s, (u64)sid) == 0);
  CHECK(wired_server_wt_stream_unsent(s, (u64)sid) == 0);
  CHECK(wired_server_wt_bytes_sent(s) >= before + sizeof qxsmq_frag);
  CHECK(qxsmq_wait_got(q, sizeof qxsmq_frag));
  CHECK(qxsrvt_cl.got_n == sizeof qxsmq_frag);
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, qxsrvt_cl.got_n),
      wired_span_of(qxsmq_frag, sizeof qxsmq_frag)));
  qxsmq_end();
}

/* A session whose uni streams (both ends) start with win bytes of credit;
 * 0 when any of it failed. */
static wired_wt_session* qxsmq_up_win(qxsrv** qp, u64 win) {
  qxsrv* q = qxsrvt_start(0);
  *qp      = q;
  bytes_memset(&qxsmq_log, 0, sizeof qxsmq_log);
  if (!q) {
    return 0;
  }
  q->local.initial_max_stream_data_uni = win;
  qxsrvt_cfg.wt_on_session_close       = qxsmq_close;
  g_srvrun_env.raw_on_session          = qxsmq_session;
  if (!qxsrvt_open(q, QXSMQ_T0)) {
    return 0;
  }
  return qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_has_session)
             ? qxsmq_log.sess
             : 0;
}

static wired_wt_session* qxsmq_drain_s; /* qxsmq_drained's session */
static u64               qxsmq_drain_sid;

static int qxsmq_drained(void) {
  return !wired_server_wt_stream_inflight(qxsmq_drain_s, qxsmq_drain_sid);
}

static int qxsmq_wait_drained(qxsrv* q, wired_wt_session* s, u64 sid) {
  qxsmq_drain_s   = s;
  qxsmq_drain_sid = sid;
  return qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_drained);
}

/* A peer stream window under QXSRV_OP_MAX: a copied send above the credit
 * is staged and drained as the peer raises it (RFC 9000 4.1), so it
 * arrives whole instead of being refused forever. */
#define QXSMQ_WIN64 65536
#define QXSMQ_COPY (128u << 10)
_Static_assert(QXSMQ_COPY <= QXSRV_OP_MAX, "a copied send, not a view");

static void test_qxsrv_copied_send_small_window(void) {
  qxsrv*            q;
  wired_wt_session* s = qxsmq_up_win(&q, QXSMQ_WIN64);
  i64               sid;
  for (usz i = 0; i < sizeof qxsmq_frag; i++) {
    qxsmq_frag[i] = (u8)(i * 13 + 5);
  }
  CHECK(s != 0);
  if (!s) {
    qxsmq_end();
    return;
  }
  sid = wired_server_wt_open_uni_stream(s, wired_span_of(qxsmq_frag, 1));
  CHECK(sid >= 0);
  CHECK(
      wired_server_wt_stream_send(
          s, (u64)sid, wired_span_of(qxsmq_frag + 1, QXSMQ_COPY), 1) == 1);
  CHECK(qxsmq_wait_got(q, 1 + QXSMQ_COPY));
  CHECK(qxsrvt_cl.got_n == 1 + QXSMQ_COPY && qxsrvt_cl.fins == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, qxsrvt_cl.got_n),
      wired_span_of(qxsmq_frag, 1 + QXSMQ_COPY)));
  CHECK(qxsmq_wait_drained(q, s, (u64)sid));
  qxsmq_end();
}

/* While a staged send drains, the stream refuses with the QUIC path's
 * busy -1; once drained, the retry is taken. */
#define QXSMQ_WIN 4096

static void test_qxsrv_moq_busy_refusal_retried(void) {
  qxsrv*            q;
  wired_wt_session* s = qxsmq_up_win(&q, QXSMQ_WIN);
  wired_span        w = wired_span_of(qxsmq_frag, QXSMQ_WIN);
  i64               sid;
  CHECK(s != 0);
  if (!s) {
    qxsmq_end();
    return;
  }
  sid = wired_server_wt_open_uni_stream(
      s, wired_span_of(qxsmq_frag, QXSMQ_WIN / 2));
  CHECK(sid >= 0);
  CHECK(wired_server_wt_stream_send(s, (u64)sid, w, 0) == 1); /* staged */
  CHECK(wired_server_wt_stream_send(s, (u64)sid, w, 0) == -1);
  CHECK(qxsmq_wait_drained(q, s, (u64)sid));
  CHECK(wired_server_wt_stream_send(s, (u64)sid, w, 0) == 1);
  CHECK(qxsmq_wait_got(q, QXSMQ_WIN / 2 + 2 * QXSMQ_WIN));
  qxsmq_end();
}

/* An open refused for lack of room (the stage is busy) burns no stream
 * id and sends no RESET_STREAM: the next open gets the next id. */
static void test_qxsrv_refused_open_keeps_ids(void) {
  qxsrv*            q;
  wired_wt_session* s = qxsmq_up_win(&q, QXSMQ_WIN);
  wired_span        w = wired_span_of(qxsmq_frag, 2 * QXSMQ_WIN);
  i64               a;
  CHECK(s != 0);
  if (!s) {
    qxsmq_end();
    return;
  }
  a = wired_server_wt_open_uni_stream(s, w); /* above credit: staged */
  CHECK(a == 3);
  CHECK(wired_server_wt_open_uni(s, w) == -1);
  CHECK(qxsmq_wait_drained(q, s, (u64)a));
  CHECK(wired_server_wt_open_uni(s, wired_span_of(qxsmq_x, 1)) == 7);
  CHECK(qxsmq_wait_got(q, 2 * QXSMQ_WIN + 1));
  CHECK(qxsrvt_cl.last_sid == 7);
  qxsmq_end();
}

/* A bare FIN (wired_server_wt_stream_fin; stream_send refuses an empty
 * payload, FIN or not, as on QUIC) with the ring full is refused (busy
 * -1), never staged and lost; the retry once the ring has room is
 * written. An empty open is refused the same way without burning a
 * stream id. */
static void test_qxsrv_empty_fin_ring_full(void) {
  qxsrv*            q = qxsmq_up();
  wired_wt_session* s = qxsmq_log.sess;
  qxsrv_conn*       c;
  i64               sid;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  c   = qxsrvt_slot(q);
  sid = wired_server_wt_open_uni_stream(s, wired_span_of(qxsmq_x, 1));
  CHECK(sid == 3);
  CHECK(qxsmq_wait_got(q, 1));
  c->tx_resv = QXSRV_TX_BUF - qxsrv_tx_queued(c); /* no room for an op */
  CHECK(wired_server_wt_stream_fin(s, 3) == -1);
  CHECK(wired_server_wt_open_uni(s, wired_span_of(0, 0)) == -1);
  c->tx_resv = 0;
  CHECK(wired_server_wt_stream_send(s, 3, wired_span_of(0, 0), 1) == -1);
  CHECK(wired_server_wt_stream_fin(s, 3) == 1);
  CHECK(wired_server_wt_open_uni(s, wired_span_of(0, 0)) == 7);
  qxsrvt_rounds(q, QXSMQ_T0, TLSC_RX_CAP, 8);
  CHECK(qxsrvt_cl.fins == 2 && qxsrvt_cl.last_sid == 7);
  qxsmq_end();
}

/* ---- MoQT over QMux: the hub on wired_moqraw_io, unchanged. ---- */

static wired_moqt_hub qxsmq_hub;

static qxsrv* qxsmq_hub_up(void) {
  qxsrv* q = qxsrvt_start(0);
  if (!q) {
    return 0;
  }
  wired_moqt_init(&qxsmq_hub, wired_moqraw_io());
  qxsrvt_cfg.wt_on_stream_data    = wired_moqt_on_stream_data;
  qxsrvt_cfg.wt_stream_data_ctx   = &qxsmq_hub;
  qxsrvt_cfg.wt_on_stream_reset   = wired_moqt_on_stream_reset;
  qxsrvt_cfg.wt_stream_reset_ctx  = &qxsmq_hub;
  qxsrvt_cfg.wt_on_session_close  = wired_moqt_on_session_close;
  qxsrvt_cfg.wt_session_close_ctx = &qxsmq_hub;
  g_srvrun_env.raw_on_session     = wired_moqt_on_session_raw;
  g_srvrun_env.raw_session_ctx    = &qxsmq_hub;
  return qxsrvt_open(q, QXSMQ_T0) ? q : 0;
}

static int qxsmq_hub_peer(void) { return qxsmq_hub.peers[0].in_use; }

static int qxsmq_hub_established(void) {
  return moqsess_established(&qxsmq_hub.peers[0].sess);
}

/* The client's SETUP on its uni control stream (draft-22 6.3). */
static u64 qxsmq_client_setup(void) {
  u8  msg[8];
  usz n   = mtctl_uni_ctl(msg, 0, 0);
  i64 sid = qxconn_open(&qxsrvt_cl.qx, 0);
  qxsrvt_cl_stream_send((u64)sid, mtctl_span(msg, n), 0);
  return (u64)sid;
}

static void test_qxsrv_moq_setup_roundtrip(void) {
  qxsrv* q = qxsmq_hub_up();
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_hub_peer));
  CHECK(qxsmq_hub.peers[0].ver == MOQVER_D22 && qxsmq_hub.peers[0].raw);
  CHECK(qxsmq_wait_got(q, 2));
  CHECK(qxsrvt_cl.got[0] == 0xAF && qxsrvt_cl.got[1] == 0x00);
  CHECK((qxsrvt_cl.last_sid & 3) == 3); /* server-initiated uni */
  qxsmq_client_setup();
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_hub_established));
  CHECK(qxsrvt_cl.closed_at == 0);
  qxsmq_end();
}

static int qxsmq_cl_closed(void) { return qxsrvt_cl.closed_at != 0; }

/* wired_moqt_close maps to an application CONNECTION_CLOSE (0x1d). */
static void test_qxsrv_moq_close_maps_to_0x1d(void) {
  qxsrv* q = qxsmq_hub_up();
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_hub_peer));
  CHECK(wired_moqt_close(
      &qxsmq_hub, &qxsrvt_slot(q)->sess, 3, wired_span_of(0, 0)));
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_cl_closed));
  CHECK(qxsrvt_cl.code == 3);
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  qxsmq_end();
}

/* A FIN on the client's control stream is a PROTOCOL_VIOLATION. */
static void test_qxsrv_moq_control_stream_fin_pv(void) {
  qxsrv* q = qxsmq_hub_up();
  u64    ctl;
  CHECK(q != 0);
  if (!q) {
    qxsmq_end();
    return;
  }
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_hub_peer));
  ctl = qxsmq_client_setup();
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_hub_established));
  CHECK(qxsrvt_cl_stream_send(ctl, wired_span_of(0, 0), 1));
  CHECK(qxsrvt_until(q, QXSMQ_T0, TLSC_RX_CAP, qxsmq_cl_closed));
  CHECK(qxsrvt_cl.code == WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION);
  qxsmq_end();
}

/* qmux_alpns may list only ids served over QMux: anything else is
 * refused at start instead of failing each connection after TLS. */
static void test_qxsrv_start_rejects_non_qmux_alpn(void) {
  wired_srvrun_opt o = {
      .incoming_cpu = -1,
      .core_id      = -1,
      .qmux_port    = QXSRVT_PORT,
      .qmux_alpns   = "moqt-22qx h3"};
  qxsrvt_stop();
  qxsrvt_cfg = (srvrun_cfg){.fd = -1, .id = &qxsrvt_id, .env = &g_srvrun_env};
  CHECK(qxsrv_start(&qxsrvt_cfg, &o) == 0);
  CHECK(qxsrv_active() == 0);
  o.qmux_alpns = "moqt-23qx moqt-22qx";
  CHECK(qxsrv_start(&qxsrvt_cfg, &o) != 0);
  qxsrvt_stop();
}

void test_qxsrv_moq(void) {
  test_qxsrv_wt_dispatch_owned();
  test_qxsrv_wt_unannounced_session();
  test_qxsrv_wt_unannounced_no_data();
  test_qxsrv_wt_close_in_drain();
  test_qxsrv_wt_stale_session();
  test_qxsrv_wt_usage_counts();
  test_qxsrv_wt_unrouted_documented();
  test_qxsrv_wt_routed_ops();
  test_qxsrv_wt_send_empty_refused();
  test_qxsrv_chatlive_over_qmux();
  test_qxsrv_copied_send_small_window();
  test_qxsrv_moq_busy_refusal_retried();
  test_qxsrv_refused_open_keeps_ids();
  test_qxsrv_empty_fin_ring_full();
  test_qxsrv_moq_setup_roundtrip();
  test_qxsrv_moq_close_maps_to_0x1d();
  test_qxsrv_moq_control_stream_fin_pv();
  test_qxsrv_start_rejects_non_qmux_alpn();
}
