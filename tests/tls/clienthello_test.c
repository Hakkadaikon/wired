#include "tls/handshake/core/tls/clienthello.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"
#include "tls/ext/salpn/ch_ext.h"
#include "tls/handshake/core/tls/alpn.h"

/* Walk the ClientHello extensions block and return 1 if extension `type` is
 * present. body points at the ClientHello body (after the 4-byte hs header). */
static int ch_has_ext(const u8* body, usz body_len, unsigned type) {
  usz p = 35 + 4 + 2; /* prefix + cipher_suites(2+2) + compression(1+1) */
  usz block_len, end, q;
  if (body_len < p + 2) {
    return 0;
  }
  block_len = (usz)body[p] << 8 | body[p + 1];
  q         = p + 2;
  end       = q + block_len;
  if (end > body_len) {
    return 0;
  }
  while (q + 4 <= end) {
    unsigned t    = (unsigned)body[q] << 8 | body[q + 1];
    usz      dlen = (usz)body[q + 2] << 8 | body[q + 3];
    if (t == type) {
      return 1;
    }
    q += 4 + dlen;
  }
  return 0;
}

static usz build(u8* buf, usz cap) {
  u8 random[32], pub[32];
  u8 tp[3] = {0x01, 0x02, 0x03};
  for (usz i = 0; i < 32; i++) {
    random[i] = (u8)i;
    pub[i]    = (u8)(0x40 + i);
  }
  return tls_client_hello(
      &(clienthello_in){
          random, pub, wired_span_of((const u8*)"example.com", 11),
          wired_span_of(tp, sizeof(tp))},
      &(wired_obuf){buf, cap, 0});
}

static void test_client_hello_has_all_exts(void) {
  u8  buf[512];
  u8  type;
  usz body_len;
  usz w = build(buf, sizeof(buf));
  CHECK(w > 0);
  CHECK(buf[0] == 1); /* ClientHello */
  CHECK(hs_parse(wired_span_of(buf, w), &type, &body_len) == 4);
  CHECK(type == 1);
  /* RFC 9846 4.2.2: legacy_version is fixed at 0x0303; the real version
   * rides in supported_versions (E.1). */
  CHECK(buf[4] == 0x03);
  CHECK(buf[5] == 0x03);
  CHECK(ch_has_ext(buf + 4, body_len, 0x002b)); /* supported_versions */
  CHECK(ch_has_ext(buf + 4, body_len, 0x000a)); /* supported_groups */
  CHECK(ch_has_ext(buf + 4, body_len, 0x000d)); /* signature_algorithms */
  CHECK(ch_has_ext(buf + 4, body_len, 0x0033)); /* key_share */
  CHECK(ch_has_ext(buf + 4, body_len, 0x0000)); /* server_name */
  CHECK(ch_has_ext(buf + 4, body_len, 0x0010)); /* ALPN */
  CHECK(ch_has_ext(buf + 4, body_len, 0x0039)); /* quic_transport_parameters */
}

static void test_client_hello_no_sni(void) {
  u8  buf[512], random[32], pub[32];
  u8  tp[2] = {0xff, 0x00};
  usz w;
  for (usz i = 0; i < 32; i++) {
    random[i] = 0;
    pub[i]    = 0;
  }
  w = tls_client_hello(
      &(clienthello_in){random, pub, wired_span_of(0, 0), wired_span_of(tp, 2)},
      &(wired_obuf){buf, sizeof(buf), 0});
  CHECK(w > 0);
  CHECK(!ch_has_ext(buf + 4, w - 4, 0x0000)); /* SNI omitted */
  CHECK(ch_has_ext(buf + 4, w - 4, 0x0033));  /* key_share still present */
}

static void test_client_hello_cap_guard(void) {
  u8 small[50];
  CHECK(build(small, 40) == 0);
  /* room for the fixed fields but not the first extension's header */
  CHECK(build(small, sizeof(small)) == 0);
}

/* The TLS-over-TCP ClientHello for host nip05.test (fixed random/pub). */
static usz build_tcp(u8* buf, usz cap) {
  u8 random[32], pub[32];
  for (usz i = 0; i < 32; i++) {
    random[i] = (u8)i;
    pub[i]    = (u8)(0x40 + i);
  }
  return tls_client_hello_tcp(
      &(clienthello_tcp_in){
          random, pub, wired_span_of((const u8*)"nip05.test", 10),
          TLS_ALPN_HTTP11},
      &(wired_obuf){buf, cap, 0});
}

/* The extension's data (past type and length) in the TCP ClientHello. */
static int tcp_ext(const u8* buf, usz w, u16 type, wired_span* data) {
  return salpn_find_extension(wired_span_of(buf, w), type, data);
}

/* RFC 9001 8.2 is QUIC-only: no quic_transport_parameters over TCP. */
static void test_clienthello_tcp_no_tp(void) {
  u8         buf[512];
  wired_span d;
  usz        w = build_tcp(buf, sizeof(buf));
  CHECK(w > 0 && w == 4 + ((usz)buf[1] << 16 | (usz)buf[2] << 8 | buf[3]));
  CHECK(!tcp_ext(buf, w, 0x0039, &d));
  CHECK(tcp_ext(buf, w, 0x0033, &d)); /* key_share */
  CHECK(tcp_ext(buf, w, 0x0000, &d)); /* server_name */
  CHECK(build_tcp(buf, 60) == 0);     /* cap guard */
}

/* RFC 7301 3.1: ProtocolNameList with the single entry "http/1.1". */
static void test_clienthello_tcp_alpn_http11(void) {
  static const u8 want[] = {0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  u8              buf[512];
  wired_span      d = {0};
  usz             w = build_tcp(buf, sizeof(buf));
  CHECK(tcp_ext(buf, w, 0x0010, &d));
  CHECK(bytes_span_eq(d, wired_span_of(want, sizeof(want))));
}

/* RFC 9846 4.2.2: cipher_suites is exactly {0x1301}; D8 signature
 * algorithms 0x0403, 0x0503, 0x0804, 0x0807. */
static void test_clienthello_tcp_suite_1301_only(void) {
  static const u8 sigs[] = {0, 8, 4, 3, 5, 3, 8, 4, 8, 7};
  u8              buf[512];
  wired_span      d = {0};
  usz             w = build_tcp(buf, sizeof(buf));
  CHECK(buf[4 + 34] == 0); /* empty legacy_session_id */
  CHECK(be_get_be16(buf + 4 + 35) == 2 && be_get_be16(buf + 4 + 37) == 0x1301);
  CHECK(tcp_ext(buf, w, 0x000d, &d));
  CHECK(bytes_span_eq(d, wired_span_of(sigs, sizeof(sigs))));
}

void test_clienthello(void) {
  test_client_hello_has_all_exts();
  test_client_hello_no_sni();
  test_client_hello_cap_guard();
  test_clienthello_tcp_no_tp();
  test_clienthello_tcp_alpn_http11();
  test_clienthello_tcp_suite_1301_only();
}
