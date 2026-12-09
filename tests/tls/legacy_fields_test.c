#include "test.h"

/* Build a ClientHello (RFC 8446 4.1.2) with the given legacy_version, a
 * session_id of sid_len bytes, and compression bytes comp[comp_len]. Returns
 * total handshake message length. */
static usz legacy_build_ch(
    u8* out, u16 ver, u8 sid_len, const u8* comp, u8 comp_len) {
  usz off      = hs_begin(out, 256, 1);
  out[off]     = (u8)(ver >> 8);
  out[off + 1] = (u8)ver;
  for (usz i = 0; i < 32; i++) {
    out[off + 2 + i] = (u8)i;
  }
  out[off + 34] = sid_len;
  for (usz i = 0; i < sid_len; i++) {
    out[off + 35 + i] = (u8)(0xA0 + i);
  }
  usz p            = 35 + sid_len;
  out[off + p]     = 0;
  out[off + p + 1] = 2; /* cipher_suites len */
  out[off + p + 2] = 0x13;
  out[off + p + 3] = 0x01;
  p += 4;
  out[off + p] = comp_len;
  for (usz i = 0; i < comp_len; i++) {
    out[off + p + 1 + i] = comp[i];
  }
  p += 1 + comp_len;
  out[off + p]     = 0; /* empty extensions block */
  out[off + p + 1] = 0;
  p += 2;
  hs_finish(out, off + p);
  return off + p;
}

static void test_legacy_compression_null_only(void) {
  u8  buf[256];
  u8  comp[1] = {0};
  usz w       = legacy_build_ch(buf, 0x0303, 5, comp, 1);
  CHECK(legacy_compression_ok(buf, w) == 1);
}

static void test_legacy_compression_nonnull(void) {
  u8  buf[256];
  u8  comp[1] = {1};
  usz w       = legacy_build_ch(buf, 0x0303, 0, comp, 1);
  CHECK(legacy_compression_ok(buf, w) == 0);
}

static void test_legacy_compression_extra_method(void) {
  u8  buf[256];
  u8  comp[2] = {0, 1};
  usz w       = legacy_build_ch(buf, 0x0303, 0, comp, 2);
  CHECK(legacy_compression_ok(buf, w) == 0);
}

static void test_legacy_truncated(void) {
  u8  buf[256];
  u8  comp[1] = {0};
  usz w       = legacy_build_ch(buf, 0x0303, 0, comp, 1);
  CHECK(legacy_compression_ok(buf, 3) == 0);
  CHECK(legacy_compression_ok(buf, w - 1) == 0);
}

static void test_legacy_not_client_hello(void) {
  u8  buf[256];
  u8  comp[1] = {0};
  usz w       = legacy_build_ch(buf, 0x0303, 0, comp, 1);
  buf[0]      = 2; /* ServerHello */
  CHECK(legacy_compression_ok(buf, w) == 0);
}

/* RFC 8446 4.1.2: a body cut before session_id's length, before
 * cipher_suites' length, or between compression_methods' length and its
 * one method is malformed. */
static void test_legacy_cut_bodies(void) {
  static const usz cuts[] = {34, 36, 40};
  u8               buf[256];
  u8               comp[1] = {0};
  for (usz i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
    legacy_build_ch(buf, 0x0303, 0, comp, 1);
    hs_finish(buf, 4 + cuts[i]);
    CHECK(legacy_compression_ok(buf, 4 + cuts[i]) == 0);
  }
}

/* RFC 9846 4.2.2: only legacy_version 0x0303 is acceptable; any other
 * value, or a body too short to carry it, is not. */
static void test_legacy_ch_version_only_0303(void) {
  static const u16 bad[] = {0x0300, 0x0301, 0x0302, 0x0304, 0xffff};
  u8               buf[256];
  u8               comp[1] = {0};
  usz              w       = legacy_build_ch(buf, 0x0303, 0, comp, 1);
  CHECK(legacy_ch_version_ok(buf, w) == 1);
  for (usz i = 0; i < sizeof bad / sizeof *bad; i++) {
    w = legacy_build_ch(buf, bad[i], 0, comp, 1);
    CHECK(legacy_ch_version_ok(buf, w) == 0);
  }
  legacy_build_ch(buf, 0x0303, 0, comp, 1);
  hs_finish(buf, 5);
  CHECK(legacy_ch_version_ok(buf, 5) == 0);
}

void test_legacy_fields(void) {
  test_legacy_ch_version_only_0303();
  test_legacy_cut_bodies();
  test_legacy_compression_null_only();
  test_legacy_compression_nonnull();
  test_legacy_compression_extra_method();
  test_legacy_truncated();
  test_legacy_not_client_hello();
}
