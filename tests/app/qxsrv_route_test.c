#include "app/moqt/ver/moqver.h"
#include "app/qxsrv_fixture.h"

/* qxsrv ALPN routing and the session bridge (draft-ietf-quic-qmux-02 8.1,
 * 5): a moqt-NNqx connection reaches the srvrun session callbacks with
 * its native ALPN, against a tlsc + qxconn client over loopback. */

#define QXSRT_T0 1000

/* What the srvrun callbacks saw. */
static struct {
  int               sessions;
  wired_wt_session* sess;
  u8                alpn[16];
  usz               alpn_n;
  u64               sid;
  u8                data[8];
  usz               data_n;
  int               fin;
  int               closes;
  wired_wt_session* closed;
  int               wt_sessions;
} qxsrt_log;

/* Registered so a TLS/TCP session shows it is NOT told through it. */
static void qxsrt_wt_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span proto) {
  (void)ctx, (void)s, (void)path, (void)proto;
  qxsrt_log.wt_sessions++;
}

static void qxsrt_session(void* ctx, wired_wt_session* s, wired_span alpn) {
  (void)ctx;
  qxsrt_log.sessions++;
  qxsrt_log.sess   = s;
  qxsrt_log.alpn_n = (usz)u64_min(alpn.n, sizeof qxsrt_log.alpn);
  bytes_memcpy(qxsrt_log.alpn, alpn.p, qxsrt_log.alpn_n);
}

static void qxsrt_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  usz n = (usz)u64_min(d.n, sizeof qxsrt_log.data - qxsrt_log.data_n);
  (void)ctx, (void)s;
  qxsrt_log.sid = sid;
  bytes_memcpy(qxsrt_log.data + qxsrt_log.data_n, d.p, n);
  qxsrt_log.data_n += n;
  qxsrt_log.fin |= fin;
}

static void qxsrt_close(void* ctx, wired_wt_session* s) {
  (void)ctx;
  qxsrt_log.closes++;
  qxsrt_log.closed = s;
}

/* A started TCP side wired to the logging callbacks and an open client. */
static qxsrv* qxsrt_up(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&qxsrt_log, 0, sizeof qxsrt_log);
  if (!q) {
    return 0;
  }
  qxsrvt_cfg.wt_on_stream_data   = qxsrt_data;
  qxsrvt_cfg.wt_on_session_close = qxsrt_close;
  qxsrvt_cfg.wt_on_session       = qxsrt_wt_session;
  g_srvrun_env.raw_on_session    = qxsrt_session;
  return qxsrvt_open(q, QXSRT_T0) ? q : 0;
}

static void qxsrt_end(void) {
  g_srvrun_env.raw_on_session = 0;
  qxsrvt_end();
}

static int qxsrt_has_session(void) { return qxsrt_log.sessions == 1; }

static void test_qxsrv_route_native_alpn(void) {
  qxsrv* q = qxsrt_up();
  CHECK(q != 0);
  CHECK(q && qxsrvt_until(q, QXSRT_T0, TLSC_RX_CAP, qxsrt_has_session));
  CHECK(bytes_span_eq(
      wired_span_of(qxsrt_log.alpn, qxsrt_log.alpn_n),
      wired_span_of((const u8*)"moqt-22", 7)));
  CHECK(q && qxsrt_log.sess == &qxsrvt_slot(q)->sess);
  CHECK(qxsrt_log.wt_sessions == 0); /* QMux over TLS/TCP stays raw */
  qxsrt_end();
}

static int qxsrt_got_abc(void) { return qxsrt_log.fin; }

static void test_qxsrv_route_stream_to_callback(void) {
  qxsrv* q = qxsrt_up();
  i64    sid;
  CHECK(q != 0);
  if (!q) {
    qxsrt_end();
    return;
  }
  sid = qxconn_open(&qxsrvt_cl.qx, 0);
  CHECK(sid == 2);
  CHECK(qxsrvt_cl_stream_send((u64)sid, wired_span_of((const u8*)"abc", 3), 1));
  CHECK(qxsrvt_until(q, QXSRT_T0, TLSC_RX_CAP, qxsrt_got_abc));
  CHECK(qxsrt_log.sid == 2);
  CHECK(bytes_span_eq(
      wired_span_of(qxsrt_log.data, qxsrt_log.data_n),
      wired_span_of((const u8*)"abc", 3)));
  qxsrt_end();
}

static int qxsrt_closed(void) { return qxsrt_log.closes == 1; }

/* The client's CONNECTION_CLOSE (0x1d) ends the session once. */
static void test_qxsrv_route_close_callback(void) {
  qxsrv*            q = qxsrt_up();
  wired_wt_session* s;
  wired_obuf        o = qxsrvt_cl_pt();
  CHECK(q != 0);
  if (!q) {
    qxsrt_end();
    return;
  }
  CHECK(qxsrvt_until(q, QXSRT_T0, TLSC_RX_CAP, qxsrt_has_session));
  s = &qxsrvt_slot(q)->sess;
  CHECK(qxconn_close(&qxsrvt_cl.qx, 5, wired_span_of(0, 0), &o));
  qxsrvt_cl_flush_pt(&o);
  CHECK(qxsrvt_until(q, QXSRT_T0, TLSC_RX_CAP, qxsrt_closed));
  CHECK(qxsrt_log.closed == s);
  qxsrvt_rounds(q, QXSRT_T0, TLSC_RX_CAP, 4);
  CHECK(qxsrt_log.closes == 1);
  qxsrt_end();
}

/* 8.1: each MoQT draft token with the qx suffix, nothing else. */
static void test_qxsrv_qx_alpns_list(void) {
  static const char want[] = "moqt-23qx moqt-22qx moqt-19qx moqt-18qx";
  char              out[64];
  usz               n = wired_moqt_qx_alpns(out, sizeof out);
  CHECK(n == sizeof want - 1);
  CHECK(bytes_span_eq(
      wired_span_of((const u8*)out, n + 1),
      wired_span_of((const u8*)want, sizeof want)));
  CHECK(wired_moqt_qx_alpns(out, sizeof want - 1) == 0);
}

/* An offer with no qx token gets alert 120 (no_application_protocol). */
static void test_qxsrv_alpn_h3_only_alert120(void) {
  static const u8 h3[] = {2, 'h', '3'};
  static u8       buf[TLSC_RX_CAP];
  wired_obuf      ob = obuf_of(buf, sizeof buf);
  qxsrv*          q  = qxsrvt_start(0);
  u8              rx[7];
  usz             got = 0;
  i64             fd;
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
          QXSRVT_NOW, wired_span_of(h3, sizeof h3)},
      &ob));
  CHECK(tcpc_send(fd, wired_span_of(buf, ob.len)) == (i64)ob.len);
  for (int i = 0; i < 50 && got < sizeof rx; i++) {
    i64 n;
    qxsrv_step(q, &qxsrvt_cfg, QXSRT_T0);
    poll_wait_readable(fd, 20);
    n = tcpc_recv(fd, wired_mspan_of(rx + got, sizeof rx - got));
    got += n > 0 ? (usz)n : 0;
  }
  /* RFC 9846 6: a plaintext alert record, fatal(2), description 120 */
  CHECK(got == sizeof rx && rx[0] == 0x15 && rx[3] == 0 && rx[4] == 2);
  CHECK(rx[5] == 2 && rx[6] == 120);
  tcpc_close(fd);
  qxsrvt_stop();
}

/* 5: the server's QX_TRANSPORT_PARAMETERS as the client sees them. */
static void test_qxsrv_server_tp_values(void) {
  qxsrv*      q = qxsrt_up();
  const qxtp* p = &qxsrvt_cl.qx.peer;
  CHECK(q != 0);
  CHECK(p->max_datagram_frame_size == 16382);
  CHECK(p->max_record_size == 16382);
  CHECK(p->initial_max_stream_data_uni == 262144);
  CHECK(p->initial_max_streams_bidi == 100);
  CHECK(p->initial_max_streams_uni == 100);
  CHECK(p->initial_max_data == 1048576);
  CHECK(p->max_idle_timeout_ms == STP_DEFAULT_IDLE_TIMEOUT_MS);
  CHECK(p->reset_stream_at == 1);
  qxsrt_end();
}

void test_qxsrv_route(void) {
  test_qxsrv_route_native_alpn();
  test_qxsrv_route_stream_to_callback();
  test_qxsrv_route_close_callback();
  test_qxsrv_qx_alpns_list();
  test_qxsrv_alpn_h3_only_alert120();
  test_qxsrv_server_tp_values();
}
