#include "crypto/asymmetric/ecc/p256/ecdsa_verify.h"
#include "crypto/asymmetric/ecc/p256sign/sign.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "test.h"

static void psign_hb32(const char* hex, u8 out[32]) {
  for (usz i = 0; i < 32; i++) {
    u8 hi = hex[i * 2], lo = hex[i * 2 + 1];
    out[i] = (u8)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) |
                  (lo <= '9' ? lo - '0' : lo - 'a' + 10));
  }
}

/* RFC 6979 Appendix A.2.5 key/public point for "sample". s is the low-S
 * normalized form (n - s_rfc) since the A.2.5 s exceeds n/2. */
static const char* PS_X =
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
static const char* PS_QX =
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
static const char* PS_QY =
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
static const char* PS_R =
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
static const char* PS_S =
    "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9";

/* n/2 = floor(n/2) big-endian; low-S requires s <= n/2. */
static const char* PS_NHALF =
    "7fffffff800000007fffffffffffffffde737d56d38bcca7179b7a210a88a3dd";

/* Deterministic signature matches the hand-derived RFC 6979 golden. */
static void test_p256sign_known_vector(void) {
  u8 priv[32], h[32], r[32], s[32], wr[32], ws[32];
  psign_hb32(PS_X, priv);
  psign_hb32(PS_R, wr);
  psign_hb32(PS_S, ws);
  wired_sha256((const u8*)"sample", 6, h);
  CHECK(p256sign_sign(priv, h, r, s) == 1);
  for (usz i = 0; i < 32; i++) {
    CHECK(r[i] == wr[i]);
  }
  for (usz i = 0; i < 32; i++) {
    CHECK(s[i] == ws[i]);
  }
}

/* RFC 6979 A.2.5, SHA-256, message "test": (r, s) as published. This s is
 * already below n/2, so low-S normalization leaves it unchanged. */
static void test_p256sign_test_vector(void) {
  u8 priv[32], h[32], r[32], s[32], wr[32], ws[32];
  psign_hb32(PS_X, priv);
  psign_hb32(
      "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367", wr);
  psign_hb32(
      "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083", ws);
  wired_sha256((const u8*)"test", 4, h);
  CHECK(p256sign_sign(priv, h, r, s) == 1);
  for (usz i = 0; i < 32; i++) {
    CHECK(r[i] == wr[i]);
  }
  for (usz i = 0; i < 32; i++) {
    CHECK(s[i] == ws[i]);
  }
}

/* Self-produced signature verifies under the existing verifier (round-trip). */
static void ps_roundtrip(const u8* msg, usz len) {
  u8 priv[32], qx[32], qy[32], h[32], r[32], s[32];
  psign_hb32(PS_X, priv);
  psign_hb32(PS_QX, qx);
  psign_hb32(PS_QY, qy);
  wired_sha256(msg, len, h);
  CHECK(p256sign_sign(priv, h, r, s) == 1);
  CHECK(ecdsa_p256_verify(qx, qy, r, s, h) == 1);
}

static void test_p256sign_ps_roundtrip(void) {
  ps_roundtrip((const u8*)"sample", 6);
  ps_roundtrip((const u8*)"test", 4);
  ps_roundtrip((const u8*)"", 0);
}

/* 1 if a <= b (big-endian 32-byte). */
static int le32(const u8 a[32], const u8 b[32]) {
  for (usz i = 0; i < 32; i++) {
    if (a[i] != b[i]) {
      return a[i] < b[i];
    }
  }
  return 1;
}

/* Low-S: s is never greater than n/2, and r, s are non-zero. */
static void test_p256sign_low_s(void) {
  u8 priv[32], h[32], r[32], s[32], nhalf[32], zero[32] = {0};
  psign_hb32(PS_X, priv);
  psign_hb32(PS_NHALF, nhalf);
  wired_sha256((const u8*)"test", 4, h);
  CHECK(p256sign_sign(priv, h, r, s) == 1);
  CHECK(le32(s, nhalf) == 1);
  CHECK(le32(r, zero) == 0);
  CHECK(le32(s, zero) == 0);
}

/* Verifier rejects r == 0 and s == 0: a zero scalar drops the key binding,
 * so a forged (0, s) or (r, 0) must never verify (FIPS 186-5 6.4.2). */
static void test_p256sign_verify_rejects_zero(void) {
  u8 qx[32], qy[32], h[32], r[32], s[32], zero[32] = {0};
  psign_hb32(PS_QX, qx);
  psign_hb32(PS_QY, qy);
  psign_hb32(PS_R, r);
  psign_hb32(PS_S, s);
  wired_sha256((const u8*)"sample", 6, h);
  CHECK(ecdsa_p256_verify(qx, qy, zero, s, h) == 0);
  CHECK(ecdsa_p256_verify(qx, qy, r, zero, h) == 0);
}

/* n (P-256 group order), big-endian. s == n or s > n-1 must be rejected. */
static const char* PS_N =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
static const char* PS_N_PLUS_1 =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552";

/* Verifier rejects s == n and s > n (upper bound of [1, n-1], FIPS 186-5
 * 6.4.2). PS_R/PS_QX/PS_QY/h reused so only the out-of-range s is new. */
static void test_p256sign_verify_rejects_s_out_of_range(void) {
  u8 qx[32], qy[32], h[32], r[32], s_n[32], s_np1[32];
  psign_hb32(PS_QX, qx);
  psign_hb32(PS_QY, qy);
  psign_hb32(PS_R, r);
  psign_hb32(PS_N, s_n);
  psign_hb32(PS_N_PLUS_1, s_np1);
  wired_sha256((const u8*)"sample", 6, h);
  CHECK(ecdsa_p256_verify(qx, qy, r, s_n, h) == 0);
  CHECK(ecdsa_p256_verify(qx, qy, r, s_np1, h) == 0);
}

/* d outside [1, n-1]: no signature, r and s (pre-filled 0xaa) untouched. */
static void psign_check_refused(const u8 d[32], const u8 h[32]) {
  u8 r[32], s[32];
  for (usz i = 0; i < 32; i++) {
    r[i] = 0xaa;
    s[i] = 0xaa;
  }
  CHECK(p256sign_priv_ok(d) == 0);
  CHECK(p256sign_sign(d, h, r, s) == 0);
  CHECK(r[0] == 0xaa && r[31] == 0xaa && s[0] == 0xaa && s[31] == 0xaa);
}

/* FIPS 186-5 6.4.1: d must lie in [1, n-1]; outside it no signature is
 * produced. The bounds 1 and n-1 sign and verify: d = 1 under (Gx, Gy),
 * d = n-1 under (Gx, p - Gy). */
static void test_p256sign_priv_range(void) {
  u8 d[32], h[32], r[32], s[32], gx[32], gy[32], ngy[32];
  wired_sha256((const u8*)"sample", 6, h);
  for (usz i = 0; i < 32; i++) {
    d[i] = 0;
  }
  psign_check_refused(d, h);
  psign_hb32(PS_N, d);
  psign_check_refused(d, h);
  psign_hb32(PS_N_PLUS_1, d);
  psign_check_refused(d, h);
  for (usz i = 0; i < 32; i++) {
    d[i] = 0xff;
  }
  psign_check_refused(d, h);
  psign_hb32(
      "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", gx);
  psign_hb32(
      "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", gy);
  psign_hb32(
      "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a", ngy);
  for (usz i = 0; i < 32; i++) {
    d[i] = 0;
  }
  d[31] = 1;
  CHECK(p256sign_priv_ok(d) == 1);
  CHECK(p256sign_sign(d, h, r, s) == 1 && ecdsa_p256_verify(gx, gy, r, s, h));
  psign_hb32(
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550", d);
  CHECK(p256sign_priv_ok(d) == 1);
  CHECK(p256sign_sign(d, h, r, s) == 1);
  CHECK(ecdsa_p256_verify(gx, ngy, r, s, h) == 1);
}

/* One signature drives the fixed-base multiply exactly once: the r, s
 * computed by the RFC 6979 suitability check are reused, not redone. */
static void test_p256sign_single_mulg(void) {
  u8 priv[32], h[32], r[32], s[32];
  psign_hb32(PS_X, priv);
  wired_sha256((const u8*)"sample", 6, h);
  ps_mulg_count = 0;
  CHECK(p256sign_sign(priv, h, r, s) == 1);
  CHECK(ps_mulg_count == 1);
}

/* RFC 6979 3.4 / FIPS 186-5 6.3.2: a candidate k whose signature has s = 0
 * is unsuitable (the RFC 6979 loop then draws another). With d = 1, k = 1
 * (r = Gx < n) and e = n - Gx, s = k^-1 (e + r d) = n = 0 mod n; e = 0
 * instead gives s = Gx, which is suitable. */
static void test_p256sign_s_zero_candidate_unsuitable(void) {
  static const u8 e_zero_s[32] = {
      0x94, 0xe8, 0x2e, 0x0c, 0x1e, 0xd3, 0xbd, 0xb9, 0x07, 0x43, 0x19,
      0x1a, 0x9c, 0x5b, 0xbf, 0x0d, 0x45, 0xe3, 0x7d, 0x2c, 0x79, 0x2c,
      0x6a, 0xe3, 0xff, 0x18, 0x91, 0x7d, 0x23, 0xca, 0x62, 0xbb};
  u8     one[32] = {0}, e0[32] = {0};
  ps_ctx bad = {e_zero_s, one, {0}, {0}};
  ps_ctx ok  = {e0, one, {0}, {0}};
  one[31]    = 1;
  CHECK(ps_k_suitable(one, &bad) == 0);
  CHECK(ps_k_suitable(one, &ok) == 1);
  CHECK(p256_fp_eq(ok.sv, p256_g.x));
}

void test_p256sign(void) {
  test_p256sign_test_vector();
  test_p256sign_s_zero_candidate_unsuitable();
  test_p256sign_known_vector();
  test_p256sign_single_mulg();
  test_p256sign_ps_roundtrip();
  test_p256sign_low_s();
  test_p256sign_verify_rejects_zero();
  test_p256sign_verify_rejects_s_out_of_range();
  test_p256sign_priv_range();
}
