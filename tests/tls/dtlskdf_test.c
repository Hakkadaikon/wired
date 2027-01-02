#include "tls/dtls/dtlskdf.h"

#include "common/bytes/util/bytes.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "test.h"

/* Expected values: python hmac/hashlib from the formulas of RFC 9846 7.1
 * with the "dtls13" prefix of RFC 9147 5.9, secret 00 01 .. 1f. */

static int dtlskdft_is(const u8* got, const char* hex) {
  usz n = wired_cstr_len(hex) / 2;
  for (usz i = 0; i < n; i++) {
    int v = ascii_hex((u8)hex[2 * i]) << 4 | ascii_hex((u8)hex[2 * i + 1]);
    if (got[i] != v) {
      return 0;
    }
  }
  return 1;
}

static void dtlskdft_secret(u8 s[32]) {
  for (usz i = 0; i < 32; i++) {
    s[i] = (u8)i;
  }
}

/* RFC 9147 5.9 (9147-092), 4.2.3 (9147-025) */
static void test_dtlskdf_label_uses_dtls13_prefix(void) {
  u8         s[32], o[32];
  wired_span none = {0, 0};
  dtlskdft_secret(s);
  dtlskdf_label(s, "key", none, wired_mspan_of(o, 16));
  CHECK(dtlskdft_is(o, "cc95abc258d309424ddbf7cba68bd77e"));
  dtlskdf_label(s, "iv", none, wired_mspan_of(o, 12));
  CHECK(dtlskdft_is(o, "6d3299305dd209fc865cf8f1"));
  dtlskdf_label(s, "sn", none, wired_mspan_of(o, 16));
  CHECK(dtlskdft_is(o, "c5b1a0649ea4fdafbe7e256665068222"));
  dtlskdf_derive(s, "derived", 0, o);
  CHECK(dtlskdft_is(
      o, "cc85ddfd624e7592c02fbbb2ae6b5ad458b7c4dc03e4450d0471ae716216c2fe"));
}

/* RFC 9846 7.1. The Early Secret is the one of RFC 8448 3: no label. */
static void test_dtlskdf_schedule(void) {
  u8 s[32], zero[32] = {0}, early[32], hs[32];
  dtlskdft_secret(s);
  dtlskdf_next(0, zero, early);
  CHECK(dtlskdft_is(
      early,
      "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"));
  dtlskdf_next(early, s, hs);
  CHECK(dtlskdft_is(
      hs, "f008a11183782f5f313266a61e8c9b949764d9ff668ce0d2680bf8972e069090"));
}

/* RFC 9846 4.5.3, 7.5 (5764-015: 60 bytes) */
static void test_dtlskdf_finished_and_exporter(void) {
  u8 s[32], th[32], o[60];
  dtlskdft_secret(s);
  wired_sha256((const u8*)"th", 2, th);
  dtlskdf_finished13(s, th, o);
  CHECK(dtlskdft_is(
      o, "ffdb70706c54b1d058856edc273647f330d7280cc1da77a61399762d4b2a6f69"));
  dtlskdf_export13(s, "EXTRACTOR-dtls_srtp", wired_mspan_of(o, 60));
  CHECK(dtlskdft_is(
      o,
      "eb8b7bc6476536f59509c76535c731b1e20e3081d2a8e0165d129870e254a371341d47"
      "fed0a26bfd4b9a84967514696866115940ba7016013ca0320a"));
}

/* RFC 5246 5 (5246-001): the P_SHA256 vector published on the TLS working
 * group's list, 100 bytes; and every shorter output is its prefix. */
static void test_dtlskdf_prf12_vector(void) {
  static const u8 k[16]    = {0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0, 0x17,
                              0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71, 0xdb, 0x35};
  static const u8 seed[16] = {0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31, 0x18,
                              0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5, 0x19, 0x8c};
  u8              o[100], p[100];
  dtlskdf_prf12(
      wired_span_of(k, 16), "test label", wired_span_of(seed, 16),
      wired_mspan_of(o, 100));
  CHECK(dtlskdft_is(
      o,
      "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b3017"
      "91e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9d"
      "ef9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"));
  for (usz n = 1; n < 100; n += 7) {
    bytes_memset(p, 0xee, sizeof p);
    dtlskdf_prf12(
        wired_span_of(k, 16), "test label", wired_span_of(seed, 16),
        wired_mspan_of(p, n));
    CHECK(bytes_span_eq(wired_span_of(o, n), wired_span_of(p, n)));
    CHECK(p[n] == 0xee);
  }
}

void test_dtlskdf(void) {
  test_dtlskdf_label_uses_dtls13_prefix();
  test_dtlskdf_schedule();
  test_dtlskdf_finished_and_exporter();
  test_dtlskdf_prf12_vector();
}
