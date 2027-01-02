#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"

/* The PROXY protocol in front of TLS (HAProxy's proxy-protocol.txt) on a
 * real loopback connection. Uses the POST client of qxsrv_post_test.c, whose
 * handler records the address it was given. */

#define QXPXY_V1 "PROXY TCP4 203.0.113.7 192.0.2.1 56324 443\r\n"
#define QXPXY_REQ QXPST_RL "Content-Length: 1\r\n\r\nx"

static const u8 qxpxy_lo[16]     = {[10] = 0xff, 0xff, 127, 0, 0, 1};
static const u8 qxpxy_client[16] = {[10] = 0xff, 0xff, 203, 0, 113, 7};

/* A POST side whose proxies are nets. */
static qxsrv* qxpxy_up(const char* nets) {
  qxpst_up(0);
  qxsrvt_stop();
  qxsrvt_opt.qmux_proxy = nets;
  qxpst.q = g_srvrun_env.qx = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  return qxpst.q;
}

/* A client whose connection begins with hdr instead of TLS. */
static int qxpxy_new(wired_span hdr) {
  qxsrvt_q           = qxpst.q;
  qxsrvt_cl_alpn     = wired_span_of(qxpst_h11, sizeof qxpst_h11);
  int ok             = qxsrvt_cl_new(qxpst.q, QXPST_T0, 1);
  qxsrvt_cl_alpn     = (wired_span){0, 0};
  qxsrvt_cl.app_hook = qxpst_app;
  return ok && (!hdr.n || tcpc_send(qxsrvt_cl.fd, hdr) == (i64)hdr.n);
}

/* One POST behind hdr: 1 when it was answered 200 for the address ip. */
static int qxpxy_posts(wired_span hdr, const u8* ip) {
  int ok = qxpxy_new(hdr) && qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_tls_open);
  if (ok) {
    qxpst_send(QXPXY_REQ);
  }
  return ok && qxpst_wait(QXPST_T0) && qxpst.calls == 1 &&
         bytes_span_eq(wired_span_of(qxpst.addr, 16), wired_span_of(ip, 16));
}

static int qxpxy_eof(void) { return qxsrvt_cl.eof; }

static int qxpxy_refuses(wired_span hdr) {
  return qxpxy_new(hdr) && qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpxy_eof) &&
         qxpst.calls == 0 && qxsrvt_cl.tls.state != TLSC_OPEN;
}

/* 2.1, 2.2: either version names the client, TLS follows the header. */
static void test_qxsrv_proxy_names_client(void) {
  static const u8 v2[] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A,
                          0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11,
                          0x00, 0x0C, 203,  0,    113,  7,    192,
                          0,    2,    1,    0xDC, 0x04, 0x01, 0xBB};
  CHECK(qxpxy_up("127.0.0.1") != 0);
  CHECK(qxpxy_posts(wired_span_cstr(QXPXY_V1), qxpxy_client));
  qxpst_end();
  CHECK(qxpxy_up("10.0.0.0/8,127.0.0.0/8") != 0);
  CHECK(qxpxy_posts(wired_span_of(v2, sizeof v2), qxpxy_client));
  qxpst_end();
}

/* 2.2: a connection the proxy made itself (LOCAL) keeps its own address. */
static void test_qxsrv_proxy_local(void) {
  static const u8 local[] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                             0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00, 0x00};
  CHECK(qxpxy_up("127.0.0.1") != 0);
  CHECK(qxpxy_posts(wired_span_of(local, sizeof local), qxpxy_lo));
  qxpst_end();
}

/* 2: with the protocol on, a connection without the header is closed; with
 * it off, one that has the header is no TLS connection. */
static void test_qxsrv_proxy_no_guessing(void) {
  CHECK(qxpxy_up("127.0.0.1") != 0);
  CHECK(qxpxy_refuses(wired_span_of(0, 0)));
  CHECK(qxpxy_refuses(wired_span_cstr("PROXY TCP4 1.2.3.4 1.2.3.4 1 x\r\n")));
  CHECK(qxpst.q->pending == 0);
  qxpst_end();
  CHECK(qxpxy_up(0) != 0);
  CHECK(qxpxy_refuses(wired_span_cstr(QXPXY_V1)));
  qxpst_end();
}

/* Only the named proxies get in, header or not, and nobody else holds a
 * slot. */
static void test_qxsrv_proxy_only_listed(void) {
  CHECK(qxpxy_up("127.0.0.2,fdaa::/16") != 0);
  CHECK(qxpxy_refuses(wired_span_cstr(QXPXY_V1)));
  CHECK(qxpst.q->pending == 0);
  CHECK(qxsrvt_count(qxpst.q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  qxpst_end();
}

static int qxpxy_waits(void) {
  return qxsrvt_count(qxpst.q, QXSRV_PROXY) == 1 &&
         qxpst.q->conns[0].head_n == 6;
}

/* The header shares the handshake's deadline and counts as pending. */
static void test_qxsrv_proxy_deadline(void) {
  i64 fd;
  CHECK(qxpxy_up("127.0.0.1") != 0);
  fd = qxsrvt_connect();
  CHECK(tcpc_send(fd, wired_span_cstr("PROXY ")) == 6);
  bytes_memset(&qxsrvt_cl, 0, sizeof qxsrvt_cl);
  qxsrvt_cl.fd = -1;
  CHECK(qxpst_until(QXPST_T0, 0, qxpxy_waits));
  CHECK(qxpst.q->pending == 1);
  qxsrv_step(qxpst.q, &qxsrvt_cfg, QXPST_T0 + QXSRV_HS_TIMEOUT_MS - 1);
  CHECK(qxpxy_waits());
  qxsrv_step(qxpst.q, &qxsrvt_cfg, QXPST_T0 + QXSRV_HS_TIMEOUT_MS);
  CHECK(qxsrvt_eof(fd) && qxpst.q->pending == 0);
  tcpc_close(fd);
  qxpst_end();
}

/* Shutdown drops a connection still in its header. */
static void test_qxsrv_proxy_shutdown(void) {
  i64 fd;
  CHECK(qxpxy_up("127.0.0.1") != 0);
  fd = qxsrvt_connect();
  CHECK(tcpc_send(fd, wired_span_cstr("PROXY ")) == 6);
  bytes_memset(&qxsrvt_cl, 0, sizeof qxsrvt_cl);
  qxsrvt_cl.fd = -1;
  CHECK(qxpst_until(QXPST_T0, 0, qxpxy_waits));
  qxsrv_shutdown(qxpst.q, QXPST_T0);
  CHECK(qxsrv_drained(qxpst.q));
  tcpc_close(fd);
  qxpst_end();
}

static void test_qxsrv_proxy_bad_list(void) {
  CHECK(qxpxy_up("") == 0);
  CHECK(qxpxy_up("127.0.0.1/33") == 0);
  CHECK(
      qxpxy_up(
          "1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1,"
          "1.1.1.1,1.1.1.1") == 0);
  qxpst_end();
}

void test_qxsrv_proxy(void) {
  test_qxsrv_proxy_names_client();
  test_qxsrv_proxy_local();
  test_qxsrv_proxy_no_guessing();
  test_qxsrv_proxy_only_listed();
  test_qxsrv_proxy_deadline();
  test_qxsrv_proxy_shutdown();
  test_qxsrv_proxy_bad_list();
}
