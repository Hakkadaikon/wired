#include "app/http1/ws/wsfr.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* RFC 6455 5.2 frame codec: the 5.7 examples, the header rejections and
 * the server's minimal unmasked frames. */

static u8 wsfrt_big[65536 + WSFR_HDR_MAX];
static u8 wsfrt_src[65536];

static wsfr_res wsfrt_parse(const u8* p, usz n, wsfr_hdr* h, u64 max) {
  return wsfr_parse(wired_span_of(p, n), h, max);
}

static void test_wsfr_rfc6455_examples(void) {
  static const u8 hello[]  = {0x81, 0x05, 'H', 'e', 'l', 'l', 'o'};
  static const u8 masked[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d,
                              0x7f, 0x9f, 0x4d, 0x51, 0x58};
  static const u8 b256[]   = {0x82, 0x7e, 0x01, 0x00};
  static const u8 b64k[]   = {0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0};
  u8              p[5];
  wsfr_hdr        h;
  CHECK(wsfrt_parse(hello, sizeof hello, &h, 16382) == WSFR_OK);
  CHECK(h.fin == 1 && h.opcode == WSFR_OP_TEXT && !h.masked);
  CHECK(h.len == 5 && h.hdr == 2);
  CHECK(wsfrt_parse(masked, sizeof masked, &h, 16382) == WSFR_OK);
  CHECK(h.masked && h.len == 5 && h.hdr == 6);
  bytes_memcpy(p, masked + 6, 5);
  wsfr_unmask(p, 2, h.key, 0); /* piece by piece */
  wsfr_unmask(p + 2, 3, h.key, 2);
  CHECK(bytes_span_eq(wired_span_of(p, 5), wired_span_of(hello + 2, 5)));
  CHECK(wsfrt_parse(b256, sizeof b256, &h, 16382) == WSFR_OK);
  CHECK(h.opcode == WSFR_OP_BINARY && h.len == 256 && h.hdr == 4);
  CHECK(wsfrt_parse(b64k, sizeof b64k, &h, 16382) == WSFR_TOOBIG);
  CHECK(wsfrt_parse(b64k, sizeof b64k, &h, 65536) == WSFR_OK);
  CHECK(h.len == 65536 && h.hdr == 10);
}

static void test_wsfr_need(void) {
  static const u8 masked[] = {0x82, 0x81, 1, 2, 3};
  static const u8 ext[]    = {0x82, 0x7e, 0x01};
  wsfr_hdr        h;
  CHECK(wsfrt_parse(masked, 1, &h, 100) == WSFR_NEED);
  CHECK(wsfrt_parse(masked, sizeof masked, &h, 100) == WSFR_NEED);
  CHECK(wsfrt_parse(ext, sizeof ext, &h, 100) == WSFR_NEED);
}

static void test_wsfr_rsv_bad(void) {
  static const u8 rsv[3][2] = {{0xc2, 0}, {0xa2, 0}, {0x92, 0}};
  wsfr_hdr        h;
  for (usz i = 0; i < 3; i++) {
    CHECK(wsfrt_parse(rsv[i], 2, &h, 100) == WSFR_BAD);
  }
}

static void test_wsfr_opcode_3_bad(void) {
  static const u8 ops[] = {3, 4, 5, 6, 7, 0xb, 0xc, 0xd, 0xe, 0xf};
  wsfr_hdr        h;
  for (usz i = 0; i < sizeof ops; i++) {
    u8 f[2] = {(u8)(0x80 | ops[i]), 0};
    CHECK(wsfrt_parse(f, 2, &h, 100) == WSFR_BAD);
  }
}

static void test_wsfr_nonminimal_len_bad(void) {
  static const u8 f16[] = {0x82, 0x7e, 0x00, 0x7d};
  static const u8 f64[] = {0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  wsfr_hdr        h;
  CHECK(wsfrt_parse(f16, sizeof f16, &h, 1u << 20) == WSFR_BAD);
  CHECK(wsfrt_parse(f64, sizeof f64, &h, 1u << 20) == WSFR_BAD);
}

static void test_wsfr_top_bit_bad(void) {
  static const u8 f[] = {0x82, 0x7f, 0x80, 0, 0, 0, 0, 0, 0, 0};
  wsfr_hdr        h;
  CHECK(wsfrt_parse(f, sizeof f, &h, (u64)-1) == WSFR_BAD);
}

static void test_wsfr_control_126_bad(void) {
  static const u8 ping[]  = {0x89, 0x7e, 0x00, 0x7e};
  static const u8 close[] = {0x88, 0x7e, 0x00, 0x80};
  static const u8 ok[]    = {0x89, 0x7d};
  wsfr_hdr        h;
  CHECK(wsfrt_parse(ping, sizeof ping, &h, 1000) == WSFR_BAD);
  CHECK(wsfrt_parse(close, 2, &h, 1000) == WSFR_BAD);
  CHECK(wsfrt_parse(ok, sizeof ok, &h, 1000) == WSFR_OK);
  CHECK(h.len == 125);
}

static void test_wsfr_control_nofin_bad(void) {
  static const u8 f[3][2] = {{0x08, 0}, {0x09, 0}, {0x0a, 0}};
  static const u8 data[]  = {0x02, 0};
  wsfr_hdr        h;
  for (usz i = 0; i < 3; i++) {
    CHECK(wsfrt_parse(f[i], 2, &h, 100) == WSFR_BAD);
  }
  CHECK(wsfrt_parse(data, 2, &h, 100) == WSFR_OK);
  CHECK(h.fin == 0);
}

/* 125, 126 and 65536 bytes take 2, 4 and 10 header bytes (5.2). */
static void test_wsfr_put_minimal_unmasked(void) {
  static const usz n[3]   = {125, 126, 65536};
  static const usz hdr[3] = {2, 4, 10};
  for (usz i = 0; i < 3; i++) {
    wired_obuf o = obuf_of(wsfrt_big, sizeof wsfrt_big);
    wsfr_hdr   h;
    CHECK(
        wsfr_put(&o, WSFR_OP_BINARY, wired_span_of(wsfrt_src, n[i])) ==
        n[i] + hdr[i]);
    CHECK(o.len == n[i] + hdr[i]);
    CHECK(wsfrt_big[0] == 0x82 && !(wsfrt_big[1] & 0x80));
    CHECK(wsfr_parse(wired_span_of(wsfrt_big, o.len), &h, 65536) == WSFR_OK);
    CHECK(h.hdr == hdr[i] && h.len == n[i]);
  }
  CHECK(wsfrt_big[1] == 127 && be_get_be64(wsfrt_big + 2) == 65536);
}

static void test_wsfr_put_no_room(void) {
  u8         b[8];
  wired_obuf o = obuf_of(b, sizeof b);
  CHECK(wsfr_put(&o, WSFR_OP_BINARY, wired_span_of(wsfrt_src, 7)) == 0);
  CHECK(o.len == 0);
  CHECK(wsfr_put(&o, WSFR_OP_BINARY, wired_span_of(wsfrt_src, 6)) == 8);
  o = obuf_of(b, 3);
  CHECK(wsfr_put_close(&o, 1000) == 0 && o.len == 0);
}

static void test_wsfr_put_close(void) {
  u8         b[8];
  wired_obuf o = obuf_of(b, sizeof b);
  CHECK(wsfr_put_close(&o, 1000) == 4);
  CHECK(b[0] == 0x88 && b[1] == 2 && b[2] == 0x03 && b[3] == 0xe8);
  o = obuf_of(b, sizeof b);
  CHECK(wsfr_put_close(&o, 0) == 2);
  CHECK(b[0] == 0x88 && b[1] == 0);
}

static void test_wsfr_close_codes(void) {
  static const u16 ok[]  = {1000, 1001, 1002, 1003, 1007, 1008, 1009,
                            1010, 1011, 1012, 1013, 1014, 3000, 4999};
  static const u16 bad[] = {0, 999, 1004, 1005, 1006, 1015, 2999, 5000, 65535};
  for (usz i = 0; i < sizeof ok / sizeof ok[0]; i++) {
    CHECK(wsfr_close_code_ok(ok[i]));
  }
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(!wsfr_close_code_ok(bad[i]));
  }
}

void test_wsfr(void) {
  test_wsfr_rfc6455_examples();
  test_wsfr_need();
  test_wsfr_rsv_bad();
  test_wsfr_opcode_3_bad();
  test_wsfr_nonminimal_len_bad();
  test_wsfr_top_bit_bad();
  test_wsfr_control_126_bad();
  test_wsfr_control_nofin_bad();
  test_wsfr_put_minimal_unmasked();
  test_wsfr_put_no_room();
  test_wsfr_put_close();
  test_wsfr_close_codes();
}
