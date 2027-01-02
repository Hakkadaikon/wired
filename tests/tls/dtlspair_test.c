#include "tls/dtls/dtlspair.h"

#include "dtls_client.h"

/* A client that begins again on a host/port quartet in use: RFC 9147 5.11,
 * RFC 6347 4.2.8. */

static dtlspair  dtlsprt_p;
static int       dtlsprt_took; /* new associations that took over */
static dtlst_cli dtlsprt_old;  /* the client before */

static void dtlsprt_feed(const u8* p, usz n) {
  static u8 b[4096];
  CHECK(n <= sizeof b);
  bytes_memcpy(b, p, n);
  dtlsprt_took +=
      dtlspair_on_dgram(&dtlsprt_p, dtlst_now, wired_mspan_of(b, n), &dtlst_io);
}

static void dtlsprt_init(int cookies) {
  static dtlsck   ck;
  static const u8 addr[6] = {192, 0, 2, 9, 1, 1};
  dtls_cfg        c       = dtlst_cfg;
  c.skip_cookie           = !cookies;
  c.cookies               = &ck;
  c.addr                  = wired_span_of(addr, sizeof addr);
  dtlspair_init(&dtlsprt_p, &c);
  dtlsprt_took = 0;
}

/* A client with its own random, through the server's flight. */
static void dtlsprt_begin(int v13, u8 id) {
  dtlst_start(v13);
  dtlst_c.random[0] = id;
  dtlst_c.priv[0]   = id;
  dtlst_hello();
  dtlst_read();
  if (dtlst_c.asked) {
    dtlst_hello_opt o = dtlst_opt();
    o.cookie          = wired_span_of(dtlst_c.cookie, dtlst_c.cookie_n);
    dtlst_hello_with(o);
    dtlst_read();
  }
}

/* The client's answer before its Finished, signed with priv. */
static void dtlsprt_sign(const u8 priv[32]) {
  dtlst_cert_cli();
  if (!dtlst_c.v13) {
    dtlst_kex();
  }
  dtlst_verify(priv, 0x0403);
  dtlst_ccs();
}

static void dtlsprt_prove(void) { dtlsprt_sign(dtlsfx_cli_priv); }

/* Data of the client before arrives. */
static int dtlsprt_old_arrives(const char* s) {
  static dtlst_cli now;
  int              ok;
  now         = dtlst_c;
  dtlst_c     = dtlsprt_old;
  ok          = dtlst_app_arrives(s);
  dtlsprt_old = dtlst_c;
  dtlst_c     = now;
  return ok;
}

static int dtlsprt_state(void) { return dtls_state(dtlspair_now(&dtlsprt_p)); }

/* One association up; its client becomes the one before. */
static void dtlsprt_up(int v13, int cookies) {
  dtlst_to = dtlsprt_feed;
  dtlsprt_init(cookies);
  dtlsprt_begin(v13, 1);
  dtlsprt_prove();
  dtlst_fin(0);
  dtlst_read();
  CHECK(dtlsprt_state() == DTLS_UP && dtlsprt_took == 0);
  CHECK(dtlst_app_arrives("one"));
  dtlsprt_old = dtlst_c;
}

static int dtlsprt_sends(void) {
  return dtls_send(
      dtlspair_now(&dtlsprt_p), wired_span_of((const u8*)"x", 1), &dtlst_io);
}

/* 9147-097, -098, -099, 6347-059: the new handshake goes on, the old
 * association works until the new client's Finished, and is gone after it.
 * Every pair of versions, with cookies and without. */
static void test_dtlspair_takes_over(void) {
  for (int k = 0; k < 8; k++) {
    int cookies = k >> 2;
    dtlsprt_up(k & 1, cookies);
    dtlsprt_begin(k >> 1 & 1, 2);
    CHECK(dtlst_c.types_n > 4 && dtlst_c.asked == cookies);
    CHECK(dtlsprt_old_arrives("old, during"));
    dtlsprt_prove();
    CHECK(dtlsprt_old_arrives("old, still") && dtlsprt_took == 0);
    dtlst_fin(0);
    dtlst_read();
    CHECK(dtlsprt_took == 1 && dtlsprt_state() == DTLS_UP && dtlst_c.fin_ok);
    CHECK(dtlst_app_arrives("new") && !dtlsprt_old_arrives("old, after"));
    CHECK(dtlsprt_sends());
    dtlst_read();
    CHECK(dtlst_c.app_n == 1);
  }
  dtlst_to = 0;
}

/* RFC 9147 5.11: forged ClientHellos, and a client without the key of the
 * fingerprint's certificate, end nothing */
static void test_dtlspair_unproven_client(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    dtlsprt_up(v13, 1);
    for (u8 i = 2; i < 40; i++) {
      dtlst_start(v13);
      dtlst_c.random[0] = i;
      dtlst_hello(); /* no cookie ever comes back */
    }
    CHECK(dtlsprt_old_arrives("after many"));
    dtlsprt_begin(v13, 50);
    dtlsprt_sign(dtlsfx_srv_priv);
    dtlst_fin(0);
    CHECK(dtlsprt_took == 0 && dtlsprt_old_arrives("after a stranger"));
    /* and the place is free for the real one */
    dtlsprt_begin(v13, 60);
    dtlsprt_prove();
    dtlst_fin(0);
    CHECK(dtlsprt_took == 1 && dtlst_app_arrives("new"));
  }
  dtlst_to = 0;
}

/* A new client that falls silent leaves the place when its timer ends. */
static void test_dtlspair_silent_client(void) {
  dtlsprt_up(1, 1);
  dtlsprt_begin(1, 2);
  for (int i = 0; i < 400; i++) {
    dtlspair_tick(&dtlsprt_p, dtlst_now += 1000, &dtlst_io);
  }
  CHECK(dtlsprt_old_arrives("long after"));
  dtlsprt_begin(1, 3);
  dtlsprt_prove();
  dtlst_fin(0);
  CHECK(dtlsprt_took == 1);
  dtlst_to = 0;
}

/* After the end of an association the next ClientHello begins another. */
static void test_dtlspair_after_close(void) {
  dtlsprt_up(0, 1);
  dtls_close(dtlspair_now(&dtlsprt_p), &dtlst_io);
  CHECK(dtlsprt_state() == DTLS_CLOSED);
  dtlsprt_begin(1, 2);
  dtlsprt_prove();
  dtlst_fin(0);
  CHECK(dtlsprt_took == 1 && dtlsprt_state() == DTLS_UP);
  dtlst_to = 0;
}

static int dtlsprt_echoed;

static void dtlsprt_echo(void* ctx, wired_span app) {
  (void)ctx;
  (void)app;
  dtlsprt_echoed += dtlsprt_sends();
}

/* Data in the datagram of the Finished is already the new association's, and
 * so is an answer from within the callback. */
static void test_dtlspair_data_with_finished(void) {
  static u8     dg[4096];
  const dtls_io io = {&dtlst_w, dtlst_on_send, dtlsprt_echo};
  u8            v[32], m[64];
  usz           n;
  u64           seq;
  dtlsprt_up(1, 0);
  dtlsprt_begin(1, 2);
  dtlsprt_prove();
  n = dtlst_fin_data(v, 0);
  n = dtlst_frag(m, 20, dtlst_c.seq, wired_span_of(v, n), 0, n);
  n = dtlsrec_write(&dtlst_c.rec, 2, 22, wired_span_of(m, n), dg, &seq);
  dtlsrec_key13(dtlst_c.rec.tx, dtlst_c.c_ap, 3);
  n += dtlsrec_write(
      &dtlst_c.rec, 3, 23, wired_span_of((const u8*)"hi", 2), dg + n, &seq);
  CHECK(dtlspair_on_dgram(&dtlsprt_p, dtlst_now, wired_mspan_of(dg, n), &io));
  CHECK(dtlsprt_echoed == 1);
  dtlst_read();
  CHECK(dtlst_c.app_n == 1 && dtlst_c.app[0] == 'x');
  dtlst_to = 0;
}

void test_dtlspair(void) {
  dtlst_to = 0;
  test_dtlspair_takes_over();
  test_dtlspair_unproven_client();
  test_dtlspair_silent_client();
  test_dtlspair_after_close();
  test_dtlspair_data_with_finished();
}
