#include "crypto/pki/encoding/eckey/eckey.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/asymmetric/ecc/ed25519/ed25519.h"
#include "eckey_golden.h"
#include "test.h"
#include "tls/handshake/core/tls/x25519.h"

/* RFC 5915 3. SEC1 ECPrivateKey DER yields the 32-byte scalar. */
static void test_eckey_sec1_golden(void) {
  u8 out[32];
  CHECK(
      wired_eckey_p256_priv(
          wired_span_of(eckey_sec1_der, sizeof(eckey_sec1_der)), out) == 1);
  CHECK(ct_diff32(out, eckey_priv) == 0);
}

/* RFC 5958 2. The same key wrapped in PKCS#8 yields the same scalar. */
static void test_eckey_pkcs8_golden(void) {
  u8 out[32];
  CHECK(
      wired_eckey_p256_priv(
          wired_span_of(eckey_pkcs8_der, sizeof(eckey_pkcs8_der)), out) == 1);
  CHECK(ct_diff32(out, eckey_priv) == 0);
}

/* Copy the SEC1 golden and overwrite one byte at off. */
static wired_span mutated(u8* buf, usz off, u8 v) {
  bytes_memcpy(buf, eckey_sec1_der, sizeof(eckey_sec1_der));
  buf[off] = v;
  return wired_span_of(buf, sizeof(eckey_sec1_der));
}

/* Broken outer tag and unsupported version INTEGER are rejected. */
static void test_eckey_bad_structure(void) {
  u8 buf[sizeof(eckey_sec1_der)];
  u8 out[32];
  /* SEC1 layout: [0]=SEQUENCE, [4]=version, [6]=scalar length. */
  CHECK(eckey_sec1_der[4] == 0x01 && eckey_sec1_der[6] == 0x20);
  CHECK(wired_eckey_p256_priv(mutated(buf, 0, 0x31), out) == 0);
  CHECK(wired_eckey_p256_priv(mutated(buf, 4, 0x02), out) == 0);
}

/* A private key OCTET STRING of 31 or 33 bytes is not a P-256 scalar. */
static void test_eckey_bad_scalar_len(void) {
  u8 buf[sizeof(eckey_sec1_der)];
  u8 out[32];
  CHECK(wired_eckey_p256_priv(mutated(buf, 6, 0x1f), out) == 0);
  CHECK(wired_eckey_p256_priv(mutated(buf, 6, 0x21), out) == 0);
}

/* Copy the SEC1 golden and overwrite the 32-byte scalar at bytes 7..38. */
static wired_span scalar_at(u8* buf, const u8 v[32]) {
  bytes_memcpy(buf, eckey_sec1_der, sizeof(eckey_sec1_der));
  bytes_memcpy(buf + 7, v, 32);
  return wired_span_of(buf, sizeof(eckey_sec1_der));
}

/* FIPS 186-5 6.4.1: a scalar outside [1, n-1] is refused even though the
 * DER structure itself is well-formed. */
static void test_eckey_p256_priv_range(void) {
  static const u8 zero[32] = {0};
  static const u8 one[32]  = {[31] = 1};
  /* P-256 order n, and n-1/n+1 (no byte-31 carry either way). */
  static const u8 n[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
                           0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                           0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
                           0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
  static const u8 n_minus_1[32] = {
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
      0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50};
  static const u8 n_plus_1[32] = {
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
      0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x52};
  u8 buf[sizeof(eckey_sec1_der)];
  u8 out[32];
  CHECK(wired_eckey_p256_priv(scalar_at(buf, zero), out) == 0);
  CHECK(wired_eckey_p256_priv(scalar_at(buf, n), out) == 0);
  CHECK(wired_eckey_p256_priv(scalar_at(buf, n_plus_1), out) == 0);
  CHECK(wired_eckey_p256_priv(scalar_at(buf, one), out) == 1);
  CHECK(ct_diff32(out, one) == 0);
  CHECK(wired_eckey_p256_priv(scalar_at(buf, n_minus_1), out) == 1);
  CHECK(ct_diff32(out, n_minus_1) == 0);
}

/* Truncated DER is rejected. */
static void test_eckey_truncated(void) {
  u8 out[32];
  CHECK(wired_eckey_p256_priv(wired_span_of(eckey_sec1_der, 10), out) == 0);
  CHECK(wired_eckey_p256_priv(wired_span_of(0, 0), out) == 0);
}

/* RFC 8410 7. Encoding the golden Ed25519 seed reproduces the exact
 * OneAsymmetricKey DER OpenSSL emits (hand-decoded byte layout documented
 * in eckey_golden.h). */
static void test_eckey_ed25519_encode_golden(void) {
  u8         buf[64];
  wired_obuf o = obuf_of(buf, sizeof(buf));
  CHECK(wired_eckey_ed25519_pkcs8_encode(eckey_ed25519_seed, &o) == 1);
  CHECK(o.len == sizeof(eckey_ed25519_pkcs8_der));
  CHECK(ct_diffn(buf, eckey_ed25519_pkcs8_der, o.len) == 0);
}

/* Encoding fails when out has no room for the 48-byte encoding. */
static void test_eckey_ed25519_encode_too_small(void) {
  u8         buf[47];
  wired_obuf o = obuf_of(buf, sizeof(buf));
  CHECK(wired_eckey_ed25519_pkcs8_encode(eckey_ed25519_seed, &o) == 0);
}

/* RFC 8410 7. Decoding the OpenSSL-produced OneAsymmetricKey DER (P-256
 * golden's Ed25519 counterpart) yields the same 32-byte seed. */
static void test_eckey_curve25519_decode_golden(void) {
  u8 out[32];
  CHECK(
      wired_eckey_curve25519_priv(
          wired_span_of(
              eckey_ed25519_pkcs8_der, sizeof(eckey_ed25519_pkcs8_der)),
          out) == 1);
  CHECK(ct_diff32(out, eckey_ed25519_seed) == 0);
}

/* Round-trip: wired_eckey_ed25519_pkcs8_encode then
 * wired_eckey_curve25519_priv reproduces the original seed exactly. */
static void test_eckey_ed25519_roundtrip(void) {
  u8         buf[64], out[32];
  wired_obuf o = obuf_of(buf, sizeof(buf));
  CHECK(wired_eckey_ed25519_pkcs8_encode(eckey_ed25519_seed, &o) == 1);
  CHECK(wired_eckey_curve25519_priv(wired_span_of(buf, o.len), out) == 1);
  CHECK(ct_diff32(out, eckey_ed25519_seed) == 0);
}

/* RFC 8032 7.1 TEST 1: importing the OneAsymmetricKey-wrapped secret key and
 * deriving its public key (RFC 8032 5.1.5, which clamps internally) yields
 * the RFC-published public key, proving the decoder returns the seed
 * unaltered for the clamp-on-use signing primitive to consume. */
static void test_eckey_ed25519_import_then_keypair(void) {
  u8 seed[32], pub[32];
  CHECK(
      wired_eckey_curve25519_priv(
          wired_span_of(
              eckey_ed25519_test1_pkcs8_der,
              sizeof(eckey_ed25519_test1_pkcs8_der)),
          seed) == 1);
  /* RFC 8410 7: the seed is imported verbatim (DER bytes 16..47), no
   * masking at import; RFC 8032 5.1.5's clamp happens on use below. */
  CHECK(ct_diff32(seed, eckey_ed25519_test1_pkcs8_der + 16) == 0);
  CHECK(ed25519_keypair(seed, pub) == 1);
  CHECK(ct_diff32(pub, eckey_ed25519_test1_pub) == 0);
}

/* RFC 7748 5.2 X25519 test vector: Alice's private key is RAW (not itself a
 * validly clamped scalar -- see the comment on eckey_x25519_alice_raw
 * in eckey_golden.h). Importing it via wired_eckey_curve25519_priv must
 * return those exact unclamped bytes; only wired_x25519_base's internal RFC
 * 7748 5 decodeScalar25519 clamping, applied on use, makes X25519(a, 9)
 * match Alice's published public key. */
static void test_eckey_x25519_import_clamped_on_use(void) {
  u8 scalar[32], pub[32];
  CHECK(
      wired_eckey_curve25519_priv(
          wired_span_of(
              eckey_x25519_alice_pkcs8_der,
              sizeof(eckey_x25519_alice_pkcs8_der)),
          scalar) == 1);
  /* The decoder does not clamp: the imported bytes equal the raw input. */
  CHECK(ct_diff32(scalar, eckey_x25519_alice_raw) == 0);
  CHECK(wired_x25519_base(pub, scalar) == 1);
  CHECK(ct_diff32(pub, eckey_x25519_alice_pub) == 0);
}

/* Wrong version (SEC1's version 1, not PKCS#8's 0) is rejected. */
static void test_eckey_curve25519_wrong_version(void) {
  u8 buf[sizeof(eckey_ed25519_pkcs8_der)];
  u8 out[32];
  bytes_memcpy(buf, eckey_ed25519_pkcs8_der, sizeof(eckey_ed25519_pkcs8_der));
  buf[4] = 0x01; /* version INTEGER value */
  CHECK(wired_eckey_curve25519_priv(wired_span_of(buf, sizeof(buf)), out) == 0);
}

/* A privateKey octet count other than 32 is rejected. */
static void test_eckey_curve25519_bad_len(void) {
  u8 buf[sizeof(eckey_ed25519_pkcs8_der)];
  u8 out[32];
  bytes_memcpy(buf, eckey_ed25519_pkcs8_der, sizeof(eckey_ed25519_pkcs8_der));
  buf[15] = 0x1f; /* inner OCTET STRING length octet (34 -> 31) */
  CHECK(wired_eckey_curve25519_priv(wired_span_of(buf, sizeof(buf)), out) == 0);
}

/* RFC 8410 7 / RFC 5958 2: a version-1 key carrying publicKey [1] (the RFC's
 * own example) decodes to its seed, whose public key is the one it carries;
 * the same bytes relabelled version 0, or version 2, are rejected. */
static void test_eckey_curve25519_v1_with_pubkey(void) {
  u8         buf[sizeof(eckey_ed25519_v1_pkcs8_der)];
  u8         out[32], pub[32];
  wired_span s = wired_span_of(buf, sizeof(buf));
  bytes_memcpy(buf, eckey_ed25519_v1_pkcs8_der, sizeof(buf));
  CHECK(wired_eckey_curve25519_priv(s, out) == 1);
  CHECK(ct_diff32(out, buf + 16) == 0);
  CHECK(ed25519_keypair(out, pub) == 1);
  CHECK(ct_diff32(pub, buf + sizeof(buf) - 32) == 0);
  buf[4] = 0x00; /* version 0 must not carry publicKey */
  CHECK(wired_eckey_curve25519_priv(s, out) == 0);
  buf[4] = 0x02;
  CHECK(wired_eckey_curve25519_priv(s, out) == 0);
}

/* Copy src (n bytes) to buf and overwrite one byte at off. */
static wired_span eckey_mut(u8* buf, const u8* src, usz n, usz off, u8 v) {
  bytes_memcpy(buf, src, n);
  buf[off] = v;
  return wired_span_of(buf, n);
}

/* RFC 5915 3 / RFC 5958 2: a field carrying the wrong tag is rejected -- the
 * SEC1 privateKey OCTET STRING [5], the PKCS#8 privateKeyAlgorithm SEQUENCE
 * [6] and its wrapped ECPrivateKey SEQUENCE [29]. */
static void test_eckey_p256_wrong_tags(void) {
  u8 buf[sizeof(eckey_pkcs8_der)];
  u8 out[32];
  CHECK(eckey_sec1_der[5] == 0x04 && eckey_pkcs8_der[6] == 0x30);
  CHECK(eckey_pkcs8_der[29] == 0x30);
  CHECK(wired_eckey_p256_priv(mutated(buf, 5, 0x05), out) == 0);
  CHECK(
      wired_eckey_p256_priv(
          eckey_mut(buf, eckey_pkcs8_der, sizeof(eckey_pkcs8_der), 6, 0x31),
          out) == 0);
  CHECK(
      wired_eckey_p256_priv(
          eckey_mut(buf, eckey_pkcs8_der, sizeof(eckey_pkcs8_der), 29, 0x31),
          out) == 0);
}

/* RFC 8410 7: the outer SEQUENCE [0], the privateKey OCTET STRING [12] and
 * the CurvePrivateKey OCTET STRING inside it [14] each reject a wrong tag. */
static void test_eckey_curve25519_wrong_tags(void) {
  static const usz off[] = {0, 12, 14};
  static const u8  bad[] = {0x31, 0x05, 0x05};
  u8               buf[sizeof(eckey_ed25519_pkcs8_der)];
  u8               out[32];
  for (usz i = 0; i < 3; i++) {
    wired_span s =
        eckey_mut(buf, eckey_ed25519_pkcs8_der, sizeof(buf), off[i], bad[i]);
    CHECK(wired_eckey_curve25519_priv(s, out) == 0);
  }
}

void test_eckey(void) {
  test_eckey_p256_wrong_tags();
  test_eckey_curve25519_wrong_tags();
  test_eckey_sec1_golden();
  test_eckey_pkcs8_golden();
  test_eckey_bad_structure();
  test_eckey_bad_scalar_len();
  test_eckey_p256_priv_range();
  test_eckey_truncated();
  test_eckey_ed25519_encode_golden();
  test_eckey_ed25519_encode_too_small();
  test_eckey_curve25519_decode_golden();
  test_eckey_ed25519_roundtrip();
  test_eckey_ed25519_import_then_keypair();
  test_eckey_x25519_import_clamped_on_use();
  test_eckey_curve25519_wrong_version();
  test_eckey_curve25519_bad_len();
  test_eckey_curve25519_v1_with_pubkey();
}
