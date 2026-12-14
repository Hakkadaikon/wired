#include "crypto/symmetric/hash/hash/sha1.h"

#include "common/bytes/text/text.h"
#include "test.h"

/* SHA-1 of the cstr m equals the lowercase hex hex. */
static int sha1t_eq(const char* m, const char* hex) {
  u8   d[SHA1_DIGEST];
  char got[2 * SHA1_DIGEST + 1];
  sha1_digest((const u8*)m, wired_cstr_len(m), d);
  wired_hex_encode(got, sizeof got, wired_span_of(d, SHA1_DIGEST));
  return wired_cstr_eq(got, hex);
}

/* FIPS 180-4 6.1 examples ("abc", the empty message, and the 56-byte
 * message whose padding spills into a second block). */
static void test_sha1_fips180_vectors(void) {
  CHECK(sha1t_eq("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
  CHECK(sha1t_eq("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
  CHECK(sha1t_eq(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      "84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
}

/* SHA-1 of n bytes of 'a'. */
static int sha1t_a(usz n, const char* hex) {
  u8   m[64], d[SHA1_DIGEST];
  char got[2 * SHA1_DIGEST + 1];
  for (usz i = 0; i < n; i++) {
    m[i] = 'a';
  }
  sha1_digest(m, n, d);
  wired_hex_encode(got, sizeof got, wired_span_of(d, SHA1_DIGEST));
  return wired_cstr_eq(got, hex);
}

/* FIPS 180-4 5.1.1 padding edges: 55 bytes is the longest message whose
 * length still fits its last block, 64 bytes fills a block exactly; the
 * 112-byte FIPS example takes two blocks plus a padding block. */
static void test_sha1_padding_boundaries(void) {
  CHECK(sha1t_a(55, "c1c8bbdc22796e28c0e15163d20899b65621d65a"));
  CHECK(sha1t_a(64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"));
  CHECK(sha1t_eq(
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
      "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      "a49b2446a02c645bf419f995b67091253a04a259"));
}

void test_sha1(void) {
  test_sha1_fips180_vectors();
  test_sha1_padding_boundaries();
}
