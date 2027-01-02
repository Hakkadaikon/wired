#include "dtls_client.h"
#include "tls/dtls/dtlsck.h"

/* The cookie exchange: RFC 9147 5.1, RFC 6347 4.2.1, RFC 9846 4.1, 4.3.2. */

#define DTLSCKT_BOTH(v13) for (int v13 = 0; v13 < 2; v13++)

static dtlsck   dtlsckt_c;
static const u8 dtlsckt_addr[6] = {192, 0, 2, 7, 0x12, 0x34};

static dtls_cfg dtlsckt_cfg(void) {
  dtls_cfg c    = dtlst_cfg;
  c.skip_cookie = 0;
  c.cookies     = &dtlsckt_c;
  c.addr        = wired_span_of(dtlsckt_addr, sizeof dtlsckt_addr);
  return c;
}

/* A server that has met nobody, and the same client. */
static void dtlsckt_fresh(void) {
  dtls_cfg c = dtlsckt_cfg();
  dtls_init(&dtlst_s, &c);
}

static void dtlsckt_start(int v13) {
  dtlst_start(v13);
  dtlsckt_fresh();
}

static dtlst_hello_opt dtlsckt_opt(void) {
  dtlst_hello_opt o = dtlst_opt();
  o.cookie          = wired_span_of(dtlst_c.cookie, dtlst_c.cookie_n);
  return o;
}

/* The ClientHello again, with the cookie. */
static void dtlsckt_again(void) { dtlst_hello_with(dtlsckt_opt()); }

/* Through the request for the cookie. */
static void dtlsckt_asked(int v13) {
  dtlsckt_start(v13);
  dtlst_hello();
  dtlst_read();
  CHECK(dtlst_c.asked == 1 && dtlst_s.rec.mode == DTLSREC_MODE_NONE);
}

static void dtlsckt_finish(void) {
  dtlst_cert_cli();
  if (!dtlst_c.v13) {
    dtlst_kex();
  }
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_ccs();
  dtlst_fin(0);
  dtlst_read();
}

/* 9147-048, 6347-024: by default every handshake has the exchange, and both
 * transcripts hold with it (RFC 9846 4.1, RFC 6347 4.2.6) */
static void test_dtls_cookie_handshake(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_asked(v13);
    dtlsckt_again();
    dtlst_read();
    dtlsckt_finish();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlst_c.fin_ok && dtlst_c.cv_ok);
    CHECK(dtlst_c.asked == 1 && dtlst_app_arrives("after the cookie"));
  }
}

/* RFC 9147 5.1, RFC 6347 4.2.1: the server keeps nothing. One that never saw
 * the first ClientHello goes on with the second. */
static void test_dtls_cookie_needs_no_state(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_asked(v13);
    dtlsckt_fresh();
    dtlsckt_again();
    dtlst_read();
    CHECK(dtlst_c.types_n == (v13 ? 7 : 6));
    dtlsckt_finish();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  }
}

/* The exact requests. 1.3: RFC 9846 4.2.3, 4.2.4, 4.3.1, 4.3.2; 1.2: RFC 6347
 * 4.2.1, with server_version 1.0. */
static void test_dtls_cookie_request_bytes(void) {
  static const u8 hrr_rec[25] = {22, 0xfe, 0xfd, 0,    0, 0, 0,  0,   0,
                                 0,  0,    0,    0x80, 2, 0, 0,  116, 0,
                                 0,  0,    0,    0,    0, 0, 116};
  static const u8 hrr[52]     = {
      0xfe, 0xfd, 0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe,
      0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16,
      0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33,
      0x9c, 0,    0x13, 0x01, 0,    0,    76,   0,    43,   0,    2,
      0xfe, 0xfc, 0,    44,   0,    66,   0,    64};
  static const u8 hvr[28] = {22, 0xfe, 0xfd, 0, 0,  0,    0,    0, 0, 0,
                             0,  0,    47,   3, 0,  0,    35,   0, 0, 0,
                             0,  0,    0,    0, 35, 0xfe, 0xff, 32};
  dtlsckt_start(1);
  dtlst_hello();
  CHECK(dtlst_w.n == 1 && dtlst_w.len[0] == 25 + 52 + 64);
  CHECK(bytes_span_eq(
      wired_span_of(dtlst_w.dg[0], 25), wired_span_of(hrr_rec, 25)));
  CHECK(bytes_span_eq(
      wired_span_of(dtlst_w.dg[0] + 25, 52), wired_span_of(hrr, 52)));
  dtlsckt_start(0);
  dtlst_hello();
  CHECK(dtlst_w.n == 1 && dtlst_w.len[0] == 28 + 32);
  CHECK(
      bytes_span_eq(wired_span_of(dtlst_w.dg[0], 28), wired_span_of(hvr, 28)));
}

/* RFC 6347 4.2.1, 4.2.2: the answer takes its record number and message_seq
 * from the ClientHello, the ServerHello alike, and the flight counts on */
static void test_dtls_cookie_numbers(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_start(v13);
    dtlst_c.rec.seq0 = 40;
    dtlst_hello();
    CHECK(be_get_be64(dtlst_w.dg[0] + 3) == 40);
    CHECK(be_get_be16(dtlst_w.dg[0] + 17) == 0);
    dtlst_read();
    dtlst_c.rec.seq0 = 77;
    dtlsckt_again();
    CHECK(be_get_be64(dtlst_w.dg[0] + 3) == 77);
    CHECK(dtlst_w.dg[0][13] == 2 && be_get_be16(dtlst_w.dg[0] + 17) == 1);
    CHECK(dtlst_s.rec.seq0 > 77);
  }
}

/* A request that was lost: the repeated ClientHello gets another, which
 * costs the server no memory and no timer */
static void test_dtls_cookie_request_lost(void) {
  DTLSCKT_BOTH(v13) {
    usz n;
    dtlsckt_start(v13);
    dtlst_hello();
    n           = dtlst_w.len[0];
    dtlst_w.n   = 0;
    dtlst_c.seq = 0;
    dtls_tick(&dtlst_s, dtlst_now + 100000, &dtlst_io);
    CHECK(dtlst_w.n == 0);
    sha256_init(&dtlst_c.th);
    dtlst_hello();
    CHECK(dtlst_w.n == 1 && dtlst_w.len[0] == n);
    dtlst_read();
    dtlsckt_again();
    dtlst_read();
    dtlsckt_finish();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  }
}

/* RFC 9147 5.1: a wrong cookie is an illegal_parameter, and the client may
 * begin again; RFC 6347 4.2.1: it counts as no cookie */
static int dtlsckt_refused(dtlst_hello_opt o) {
  dtlst_c.asked = 0;
  dtlst_c.alert = -1;
  dtlst_hello_with(o);
  dtlst_read();
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_NONE && dtlst_s.out.n == 0);
  return dtlst_c.v13 ? dtlst_c.alert == 47 && dtlst_c.asked == 0
                     : dtlst_c.alert == -1 && dtlst_c.asked == 1;
}

static void test_dtls_cookie_wrong(void) {
  DTLSCKT_BOTH(v13) {
    for (usz i = 0; i < (v13 ? 64u : 32u); i++) {
      dtlsckt_asked(v13);
      dtlst_c.cookie[i] ^= 0x10;
      CHECK(dtlsckt_refused(dtlsckt_opt()));
    }
    dtlsckt_asked(v13);
    dtlst_c.cookie_n = v13 ? 63 : 31;
    CHECK(dtlsckt_refused(dtlsckt_opt()));
    dtlsckt_asked(v13);
    dtlst_c.cookie[dtlst_c.cookie_n++] = 0;
    CHECK(dtlsckt_refused(dtlsckt_opt()));
  }
}

/* The wait goes on after a refusal: the next ClientHello is a first one. */
static void test_dtls_cookie_restart(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_asked(v13);
    dtlst_c.cookie[3] ^= 1;
    CHECK(dtlsckt_refused(dtlsckt_opt()));
    dtlst_c.seq = 0;
    dtlsmsg_init(&dtlst_c.in);
    sha256_init(&dtlst_c.th);
    dtlst_hello();
    dtlst_read();
    dtlsckt_again();
    dtlst_read();
    dtlsckt_finish();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  }
}

/* RFC 9147 11: a cookie depends on the client's address. RFC 6347 4.2.1: and
 * on version, random, session_id, cipher_suites and compression_methods. */
static void test_dtls_cookie_is_bound(void) {
  static const u8 other[6] = {192, 0, 2, 7, 0x12, 0x35};
  DTLSCKT_BOTH(v13) {
    dtls_cfg        c = dtlsckt_cfg();
    dtlst_hello_opt o;
    c.addr = wired_span_of(other, sizeof other);
    dtlsckt_asked(v13);
    dtls_init(&dtlst_s, &c);
    CHECK(dtlsckt_refused(dtlsckt_opt()));
    dtlsckt_asked(v13);
    dtlst_c.random[31] ^= 1;
    CHECK(dtlsckt_refused(dtlsckt_opt()));
    dtlsckt_asked(v13);
    o       = dtlsckt_opt();
    o.sid_n = 4;
    CHECK(dtlsckt_refused(o));
    dtlsckt_asked(v13);
    o          = dtlsckt_opt();
    o.suites   = "\x13\x01\xc0\x2b\x13\x02";
    o.suites_n = 6;
    CHECK(dtlsckt_refused(o));
  }
  dtlsckt_asked(0);
  {
    dtlst_hello_opt o = dtlsckt_opt();
    o.comp_n          = 2;
    CHECK(dtlsckt_refused(o));
  }
}

/* A cookie of one version is none of the other's. */
static void test_dtls_cookie_of_the_other_version(void) {
  dtlsckt_asked(1);
  dtlst_c.v13      = 0;
  dtlst_c.cookie_n = 32;
  bytes_memcpy(dtlst_c.cookie, dtlst_c.cookie + 32, 32);
  CHECK(dtlsckt_refused(dtlsckt_opt()));
}

/* RFC 9147 5.1: secrets change, and the one before the last is accepted for a
 * time and then no more */
static void test_dtls_cookie_secret_rotation(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_c = (dtlsck){0};
    dtlsckt_asked(v13);
    dtlst_now += DTLSCK_LIFE_MS;
    dtlsckt_again();
    CHECK(dtlst_s.rec.mode != DTLSREC_MODE_NONE && dtlsckt_c.live == 2);
    dtlsckt_c = (dtlsck){0};
    dtlsckt_asked(v13);
    dtlst_now += 2 * DTLSCK_LIFE_MS;
    CHECK(dtlsckt_refused(dtlsckt_opt()));
  }
}

/* No cookie is good for more than two lives of a secret, whenever in its
 * life it was made and however the server is called in between. */
static void test_dtlsck_lifetime(void) {
  const u64 t = 500, life = DTLSCK_LIFE_MS;
  u8        mac[32], later[32];
  dtlsck    c  = {0};
  dtlsck_of of = {
      .addr = wired_span_of(dtlsckt_addr, sizeof dtlsckt_addr), .version = 13};
  CHECK(dtlsck_make(&c, t, &of, later));
  CHECK(dtlsck_make(&c, t + life - 1, &of, mac));
  CHECK(bytes_span_eq(wired_span_of(mac, 32), wired_span_of(later, 32)));
  CHECK(dtlsck_make(&c, t + life, &of, later));
  CHECK(!bytes_span_eq(wired_span_of(mac, 32), wired_span_of(later, 32)));
  CHECK(dtlsck_good(&c, t + 2 * life - 1, &of, mac));
  CHECK(!dtlsck_good(&c, t + 2 * life, &of, mac));
  CHECK(dtlsck_good(&c, t + 2 * life, &of, later));
  CHECK(!dtlsck_good(&c, t + 9 * life, &of, later));
}

/* HMAC-SHA256 computed apart, with Python's hmac: the key 00..1f over the
 * version, the address with its length, and the two hashes */
static void test_dtlsck_known_answer(void) {
  static const u8 want13[32] = {0xa6, 0x45, 0x09, 0x44, 0x89, 0x5c, 0x7d, 0x94,
                                0xcf, 0xf2, 0x52, 0xac, 0xc9, 0x28, 0x5e, 0xef,
                                0x96, 0x55, 0xce, 0x1f, 0x01, 0xc7, 0x99, 0xcf,
                                0xd9, 0x86, 0x2a, 0xb1, 0x08, 0xe9, 0x0d, 0x01};
  static const u8 want12[32] = {0xc3, 0x8a, 0x93, 0x40, 0xa9, 0xa6, 0xa2, 0xce,
                                0xe0, 0xcb, 0x5a, 0x6b, 0x96, 0x4f, 0x55, 0x4a,
                                0xaa, 0x5e, 0x6e, 0x81, 0xbe, 0xc7, 0x7b, 0x99,
                                0x81, 0x97, 0xc2, 0x49, 0x50, 0x56, 0x9c, 0xcb};
  u8              mac[32];
  dtlsck          c  = {.live = 1, .born = 1};
  dtlsck_of       of = {
      .addr = wired_span_of(dtlsckt_addr, sizeof dtlsckt_addr), .version = 13};
  for (usz i = 0; i < 32; i++) {
    c.secret[0][i] = (u8)i;
  }
  bytes_memset(of.hello, 0x11, 32);
  bytes_memset(of.first, 0x22, 32);
  CHECK(dtlsck_make(&c, 1, &of, mac));
  CHECK(bytes_span_eq(wired_span_of(mac, 32), wired_span_of(want13, 32)));
  of.version = 12;
  bytes_memset(of.first, 0, 32);
  CHECK(dtlsck_make(&c, 1, &of, mac));
  CHECK(bytes_span_eq(wired_span_of(mac, 32), wired_span_of(want12, 32)));
}

/* No randomness for a secret: no cookie that anyone could make, and no
 * handshake without one (RFC 9147 11) */
static void test_dtls_cookie_rng_failure(void) {
  DTLSCKT_BOTH(v13) {
    dtlsckt_c = (dtlsck){0};
    dtlsckt_start(v13);
    rng_test_fail_after(0);
    dtlst_hello();
    rng_test_fail_after(-1);
    dtlst_read();
    CHECK(dtlst_c.asked == 0 && dtlst_c.alert == 80);
    CHECK(dtlsckt_c.live == 0 && dtlst_s.rec.mode == DTLSREC_MODE_NONE);
  }
}

/* Left unconfigured, the exchange is not skipped but every ClientHello
 * refused. */
static void test_dtls_cookie_unconfigured(void) {
  static const u8 longer[DTLSCK_ADDR + 1] = {0};
  DTLSCKT_BOTH(v13) {
    for (int i = 0; i < 3; i++) {
      dtls_cfg c = dtlsckt_cfg();
      c.cookies  = i == 0 ? 0 : c.cookies;
      c.addr     = i == 1 ? wired_span_of(0, 0) : c.addr;
      c.addr     = i == 2 ? wired_span_of(longer, sizeof longer) : c.addr;
      dtlst_start(v13);
      dtls_init(&dtlst_s, &c);
      dtlst_hello();
      CHECK(dtlst_ended(DTLS_HANDSHAKE, 80) && dtlst_s.out.n == 0);
    }
  }
}

/* RFC 9147 5.1: the request is far below three times what came. */
static void test_dtls_cookie_request_is_small(void) {
  DTLSCKT_BOTH(v13) {
    dtlst_hello_opt o = dtlst_opt();
    o.add             = wired_span_of((const u8*)"\xfa\xfa\0\0", 4);
    dtlsckt_start(v13);
    dtlst_hello_with(o);
    CHECK(dtlst_w.n == 1 && dtlst_s.credit >= 2 * dtlst_w.bytes);
  }
}

/* One datagram full of ClientHellos gets one answer. */
static void test_dtls_cookie_one_answer(void) {
  DTLSCKT_BOTH(v13) {
    static u8       dg[3000], m[1000];
    dtlsrec         rec = {0};
    dtlst_hello_opt o   = dtlst_opt();
    usz             n   = 0;
    u64             seq;
    wired_span      b;
    o.add = wired_span_of((const u8*)"\xfa\xfa\0\0", 4);
    dtlsckt_start(v13);
    b = dtlst_hello_body(&o);
    for (u32 i = 0; i < 6; i++) {
      n += dtlsrec_write(
          &rec, 0, 22, wired_span_of(m, dtlst_frag(m, 1, i, b, 0, b.n)), dg + n,
          &seq);
    }
    dtlst_put_dg(dg, n);
    CHECK(dtlst_w.n == 1);
  }
}

/* A second ClientHello in pieces, which a fresh server has to put together
 * without having counted the first (as browsers' key shares make it) */
static void test_dtls_cookie_second_hello_in_fragments(void) {
  DTLSCKT_BOTH(v13) {
    static u8       m[2048], keep[2048];
    static u8       pad[1000];
    dtlst_hello_opt o;
    wired_span      b;
    be_put_be16(pad, 0xfafa);
    be_put_be16(pad + 2, sizeof pad - 4);
    dtlsckt_asked(v13);
    dtlsckt_fresh();
    o     = dtlsckt_opt();
    o.add = wired_span_of(pad, sizeof pad);
    b     = dtlst_hello_body(&o);
    bytes_memcpy(keep, b.p, b.n);
    b = wired_span_of(keep, b.n);
    dtlst_hash(1, 1, b);
    dtlst_put_rec(
        22, 0, wired_span_of(m, dtlst_frag(m, 1, 1, b, 90, b.n - 90)));
    CHECK(dtlst_w.n == 0);
    dtlst_put_rec(22, 0, wired_span_of(m, dtlst_frag(m, 1, 1, b, 0, 90)));
    dtlst_c.seq = 2;
    dtlst_read();
    dtlsckt_finish();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  }
}

/* RFC 9147 5.1: "A client address is valid after a cookie exchange": the
 * flight is no longer held to three times what came */
static void test_dtls_cookie_lifts_the_limit(void) {
  DTLSCKT_BOTH(v13) {
    dtlst_hello_opt o = dtlst_opt();
    u64             one;
    dtlsckt_start(v13);
    o.add = wired_span_of((const u8*)"\xfa\xfa\0\0", 4);
    dtlst_hello_with(o);
    dtlst_read();
    o.cookie      = wired_span_of(dtlst_c.cookie, dtlst_c.cookie_n);
    dtlst_w.bytes = 0;
    dtlst_hello_with(o);
    one = dtlst_w.bytes;
    dtls_tick(&dtlst_s, dtlst_now + 400, &dtlst_io);
    dtls_tick(&dtlst_s, dtlst_now + 1200, &dtlst_io);
    CHECK(dtlst_w.bytes > 2 * one && !dtlst_s.validated);
  }
}

/* A ClientHello that is no use gets its alert before any cookie. */
static void test_dtls_cookie_useless_hello(void) {
  DTLSCKT_BOTH(v13) {
    dtlst_hello_opt o = dtlst_opt();
    o.suites          = "\x13\x03";
    o.suites_n        = 2;
    dtlsckt_start(v13);
    dtlst_hello_with(o);
    CHECK(dtlst_ended(DTLS_HANDSHAKE, 40) && dtlst_c.asked == 0);
  }
}

/* RFC 9147 5.1: with skip_cookie, as after ICE, no exchange; the limit of
 * three times what came stays */
static void test_dtls_cookie_skipped(void) {
  DTLSCKT_BOTH(v13) {
    dtlst_to_flight(v13);
    CHECK(dtlst_c.asked == 0 && dtlst_c.types_n > 4 && !dtlst_s.reached);
  }
}

void test_dtls_cookie(void) {
  dtlst_to = 0;
  test_dtls_cookie_handshake();
  test_dtls_cookie_needs_no_state();
  test_dtls_cookie_request_bytes();
  test_dtls_cookie_numbers();
  test_dtls_cookie_request_lost();
  test_dtls_cookie_wrong();
  test_dtls_cookie_restart();
  test_dtls_cookie_is_bound();
  test_dtls_cookie_of_the_other_version();
  test_dtls_cookie_secret_rotation();
  test_dtlsck_lifetime();
  test_dtlsck_known_answer();
  test_dtls_cookie_rng_failure();
  test_dtls_cookie_unconfigured();
  test_dtls_cookie_request_is_small();
  test_dtls_cookie_one_answer();
  test_dtls_cookie_second_hello_in_fragments();
  test_dtls_cookie_lifts_the_limit();
  test_dtls_cookie_useless_hello();
  test_dtls_cookie_skipped();
}
