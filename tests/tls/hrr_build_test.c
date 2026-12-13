#include "tls/handshake/core/hrr/hrr_build.h"

#include "crypto/symmetric/hash/hash/sha256.h"
#include "test.h"
#include "tls/handshake/core/tls/handshake.h"

static u16 hrrt_rd16(const u8* p) { return (u16)((p[0] << 8) | p[1]); }

/* Find extension of type `t` in the block at `ext` (total bytes); on a match
 * set *elen to its ext_data length and return a pointer to ext_data, else 0. */
static const u8* hrr_find_ext(const u8* ext, usz total, u16 t, usz* elen) {
  usz i = 0;
  while (i + 4 <= total) {
    usz el = hrrt_rd16(ext + i + 2);
    if (hrrt_rd16(ext + i) == t) {
      *elen = el;
      return ext + i + 4;
    }
    i += 4 + el;
  }
  return 0;
}

/* RFC 9846 4.2.3: the random sentinel is SHA-256("HelloRetryRequest"). */
static void test_hrr_random_sentinel(void) {
  u8 fixed[32];
  wired_sha256((const u8*)"HelloRetryRequest", 17, fixed);
  for (int i = 0; i < 32; i++) {
    CHECK(hrr_random[i] == fixed[i]);
  }
}

/* RFC 9846 4.2.4: HRR wire form without cookie. */
static void test_hrr_build_no_cookie(void) {
  u8         out[256];
  usz        len, body_len, ext_total, elen;
  u8         type;
  const u8 * body, *ext, *sv, *kse;
  wired_obuf ob = obuf_of(out, sizeof out);

  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(0, 0), &ob) == 1);
  len = ob.len;
  CHECK(hs_parse(wired_span_of(out, len), &type, &body_len) == 4);
  CHECK(type == HS_SERVER_HELLO);

  body = out + 4;
  CHECK(hrrt_rd16(body) == 0x0303); /* legacy_version */
  for (int i = 0; i < 32; i++) {
    CHECK(body[2 + i] == hrr_random[i]);
  }
  CHECK(body[34] == 0); /* empty session_id */
  ext       = body + 38;
  ext_total = hrrt_rd16(ext);
  ext += 2;

  sv = hrr_find_ext(ext, ext_total, EXT_SUPPORTED_VERSIONS, &elen);
  CHECK(sv != 0 && elen == 2 && hrrt_rd16(sv) == 0x0304);

  kse = hrr_find_ext(ext, ext_total, EXT_KEY_SHARE, &elen);
  CHECK(kse != 0 && elen == 2 && hrrt_rd16(kse) == GROUP_X25519);

  CHECK(hrr_find_ext(ext, ext_total, 44, &elen) == 0); /* no cookie */
}

/* RFC 9846 4.3.2: cookie extension carries opaque cookie<1..2^16-1>. */
static void test_hrr_build_cookie(void) {
  u8         out[256], ck[5] = {1, 2, 3, 4, 5};
  usz        ext_total, elen;
  const u8 * ext, *c;
  wired_obuf ob = obuf_of(out, sizeof out);

  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(ck, 5), &ob) == 1);
  ext       = out + 4 + 38;
  ext_total = hrrt_rd16(ext);
  ext += 2;
  c = hrr_find_ext(ext, ext_total, 44, &elen);
  CHECK(c != 0 && elen == 7 && hrrt_rd16(c) == 5);
  for (int i = 0; i < 5; i++) {
    CHECK(c[2 + i] == ck[i]);
  }
}

static void test_hrr_build_overflow(void) {
  static const u8 big[1] = {0};
  u8              out[64];
  wired_obuf      ob = obuf_of(out, 8);
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(0, 0), &ob) == 0);
  /* room for the fixed head (4 + 38 + 2) but not the extensions */
  ob = obuf_of(out, 4 + 38 + 2);
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(0, 0), &ob) == 0);
  /* RFC 9846 4.3.2: cookie<1..2^16-1> -- never read past its length check */
  ob = obuf_of(out, sizeof out);
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(big, 0x10000), &ob) == 0);
}

/* RFC 9846 4.1: message_hash is msg_type 254, the usual 4-byte handshake
 * header, and the raw hash bytes as its body -- same framing hs_parse
 * expects. */
static void test_hrr_message_hash_shape(void) {
  u8  hash[32], out[64];
  u8  type;
  usz body_len, n;
  for (int i = 0; i < 32; i++) {
    hash[i] = (u8)i;
  }
  n = hrr_message_hash(hash, 32, out, sizeof(out));
  CHECK(n == 36);
  CHECK(hs_parse(wired_span_of(out, n), &type, &body_len) == 4);
  CHECK(type == 254);
  CHECK(body_len == 32);
  for (int i = 0; i < 32; i++) {
    CHECK(out[4 + i] == hash[i]);
  }
}

/* Too small a buffer for the header or the hash body is rejected. */
static void test_hrr_message_hash_overflow(void) {
  u8  hash[32], out[10];
  usz n;
  for (int i = 0; i < 32; i++) {
    hash[i] = (u8)i;
  }
  n = hrr_message_hash(hash, 32, out, sizeof(out));
  CHECK(n == 0);
}

/* RFC 9846 4.1.3/4.1.4: a 32-byte legacy_session_id (TLS over TCP) is
 * echoed, the suite and extensions follow it; 33 bytes is refused. */
static void test_hrr_build_sid(void) {
  u8         out[256], sid[33];
  usz        body_len, ext_total, elen;
  u8         type;
  wired_obuf ob = obuf_of(out, sizeof out);
  for (usz i = 0; i < sizeof sid; i++) {
    sid[i] = (u8)(0xb0 + i);
  }
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(sid, 32),
          wired_span_of(0, 0), &ob) == 1);
  CHECK(hs_parse(wired_span_of(out, ob.len), &type, &body_len) == 4);
  CHECK(4 + body_len == ob.len);
  CHECK(out[4 + 34] == 32);
  for (usz i = 0; i < 32; i++) {
    CHECK(out[4 + 35 + i] == sid[i]);
  }
  CHECK(hrrt_rd16(out + 4 + 35 + 32) == TLS_AES128_GCM_SHA256);
  CHECK(out[4 + 37 + 32] == 0); /* compression */
  ext_total = hrrt_rd16(out + 4 + 38 + 32);
  CHECK(4 + 38 + 32 + 2 + ext_total == ob.len);
  CHECK(
      hrr_find_ext(
          out + 4 + 38 + 32 + 2, ext_total, EXT_SUPPORTED_VERSIONS, &elen) !=
      0);
  ob = obuf_of(out, sizeof out);
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(sid, 33),
          wired_span_of(0, 0), &ob) == 0);
}

void test_hrr_build(void) {
  test_hrr_random_sentinel();
  test_hrr_build_no_cookie();
  test_hrr_build_cookie();
  test_hrr_build_overflow();
  test_hrr_build_sid();
  test_hrr_message_hash_shape();
  test_hrr_message_hash_overflow();
}
