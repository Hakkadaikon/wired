#include "crypto/symmetric/hash/hash/hmac_sha1.h"

#include "common/bytes/util/bytes.h"
#include "test.h"

/* HMAC-SHA-1 against RFC 2202 3, and the streaming SHA-1 under it. */

static int hs1t_same(const u8* a, const u8* b) {
  return bytes_span_eq(
      wired_span_of(a, SHA1_DIGEST), wired_span_of(b, SHA1_DIGEST));
}

/* One RFC 2202 3 case: key and data are cstrs, or key_n / data_n copies of
 * their first byte when those are not 0. */
typedef struct {
  const char* key;
  usz         key_n;
  const char* data;
  usz         data_n;
  u8          want[SHA1_DIGEST];
} hs1t_case;

static const hs1t_case hs1t_cases[] = {
    {"\x0b", 20, "Hi There", 0, {0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72,
                                 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                                 0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00}},
    {"Jefe", 0, "what do ya want for nothing?", 0, {0xef, 0xfc, 0xdf, 0x6a,
                                                    0xe5, 0xeb, 0x2f, 0xa2,
                                                    0xd2, 0x74, 0x16, 0xd5,
                                                    0xf1, 0x84, 0xdf, 0x9c,
                                                    0x25, 0x9a, 0x7c, 0x79}},
    {"\xaa", 20, "\xdd", 50, {0x12, 0x5d, 0x73, 0x42, 0xb9, 0xac, 0x11,
                              0xcd, 0x91, 0xa3, 0x9a, 0xf4, 0x8a, 0xa1,
                              0x7b, 0x4f, 0x63, 0xf1, 0x75, 0xd3}},
    {"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
     "\x11\x12\x13\x14\x15\x16\x17\x18\x19",
     0,
     "\xcd",
     50,
     {0x4c, 0x90, 0x07, 0xf4, 0x02, 0x62, 0x50, 0xc6, 0xbc, 0x84,
      0x14, 0xf9, 0xbf, 0x50, 0xc8, 0x6c, 0x2d, 0x72, 0x35, 0xda}},
    {"\x0c", 20, "Test With Truncation", 0, {0x4c, 0x1a, 0x03, 0x42, 0x4b,
                                             0x55, 0xe0, 0x7f, 0xe7, 0xf2,
                                             0x7b, 0xe1, 0xd5, 0x8b, 0xb9,
                                             0x32, 0x4a, 0x9a, 0x5a, 0x04}},
    {"\xaa",
     80,
     "Test Using Larger Than Block-Size Key - Hash Key First",
     0,
     {0xaa, 0x4a, 0xe5, 0xe1, 0x52, 0x72, 0xd0, 0x0e, 0x95, 0x70,
      0x56, 0x37, 0xce, 0x8a, 0x3b, 0x55, 0xed, 0x40, 0x21, 0x12}},
    {"\xaa",
     80,
     "Test Using Larger Than Block-Size Key and Larger Than One "
     "Block-Size Data",
     0,
     {0xe8, 0xe9, 0x9d, 0x0f, 0x45, 0x23, 0x7d, 0x78, 0x6d, 0x6b,
      0xba, 0xa7, 0x96, 0x5c, 0x78, 0x08, 0xbb, 0xff, 0x1a, 0x91}},
};

static wired_span hs1t_fill(u8* buf, const char* s, usz n) {
  if (n == 0) {
    return wired_span_of((const u8*)s, wired_cstr_len(s));
  }
  bytes_memset(buf, (u8)s[0], n);
  return wired_span_of(buf, n);
}

/* RFC 2202 3, cases 1-7: short, block-crossing and hashed keys. */
static void test_hmac_sha1_rfc2202_vectors(void) {
  for (usz i = 0; i < sizeof hs1t_cases / sizeof hs1t_cases[0]; i++) {
    const hs1t_case* c = &hs1t_cases[i];
    u8               kb[80], db[50], got[SHA1_DIGEST];
    hmac_sha1(
        hs1t_fill(kb, c->key, c->key_n), hs1t_fill(db, c->data, c->data_n),
        got);
    CHECK(hs1t_same(got, c->want));
  }
}

/* A prepared key MACs a message cut anywhere, including into an empty part,
 * like the one-shot (RFC 3711 4.2: packet then ROC), and is reusable. */
static void test_hmac_sha1_two_parts_match_one(void) {
  hmac_sha1_key k;
  u8            m[150], want[SHA1_DIGEST], got[SHA1_DIGEST];
  wired_span    key = wired_span_of((const u8*)"Jefe", 4);
  for (usz i = 0; i < sizeof m; i++) {
    m[i] = (u8)i;
  }
  hmac_sha1_key_init(&k, key);
  hmac_sha1(key, wired_span_of(m, sizeof m), want);
  for (usz cut = 0; cut <= sizeof m; cut++) {
    hmac_sha1_mac2(
        &k, wired_span_of(m, cut), wired_span_of(m + cut, sizeof m - cut), got);
    CHECK(hs1t_same(got, want));
  }
}

/* A key of exactly one block is used as is, one byte more is hashed
 * (RFC 2104 2). MACs of "x" under 64 and 65 bytes of 'k', computed with
 * Python's hmac. */
static void test_hmac_sha1_key_block_boundary(void) {
  static const u8 w64[SHA1_DIGEST] = {0x2c, 0x31, 0xea, 0xdf, 0x68, 0xd9, 0xba,
                                      0x97, 0x1a, 0xd2, 0x93, 0x39, 0xd2, 0x8c,
                                      0xe7, 0x25, 0xb0, 0x3c, 0x11, 0xf6};
  static const u8 w65[SHA1_DIGEST] = {0x72, 0x09, 0xac, 0xa7, 0x5e, 0xc6, 0x80,
                                      0x87, 0x17, 0x25, 0xfd, 0x30, 0x9a, 0xa6,
                                      0x89, 0x74, 0x66, 0x77, 0xdb, 0xd4};
  u8              kb[65], got[SHA1_DIGEST];
  wired_span      x = wired_span_of((const u8*)"x", 1);
  hmac_sha1(hs1t_fill(kb, "k", 64), x, got);
  CHECK(hs1t_same(got, w64));
  hmac_sha1(hs1t_fill(kb, "k", 65), x, got);
  CHECK(hs1t_same(got, w65));
}

/* FIPS 180-4 6.1: the digest does not depend on how the message is cut. */
static void test_sha1_stream_matches_one_shot(void) {
  u8 m[200], want[SHA1_DIGEST], got[SHA1_DIGEST];
  for (usz i = 0; i < sizeof m; i++) {
    m[i] = (u8)(i * 7);
  }
  sha1_digest(m, sizeof m, want);
  for (usz step = 1; step <= sizeof m; step++) {
    sha1_ctx s;
    sha1_init(&s);
    for (usz off = 0; off < sizeof m; off += step) {
      usz left = sizeof m - off;
      sha1_update(&s, m + off, left < step ? left : step);
      sha1_update(&s, 0, 0);
    }
    sha1_final(&s, got);
    CHECK(hs1t_same(got, want));
  }
}

/* FIPS 180-4 A.3 (the long example): one million times 'a'. */
static void test_sha1_stream_million_a(void) {
  static const u8 want[SHA1_DIGEST] = {0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda,
                                       0xa4, 0xf6, 0x1e, 0xeb, 0x2b, 0xdb, 0xad,
                                       0x27, 0x31, 0x65, 0x34, 0x01, 0x6f};
  u8              a[1000], got[SHA1_DIGEST];
  sha1_ctx        s;
  bytes_memset(a, 'a', sizeof a);
  sha1_init(&s);
  for (usz i = 0; i < 1000; i++) {
    sha1_update(&s, a, sizeof a);
  }
  sha1_final(&s, got);
  CHECK(hs1t_same(got, want));
}

void test_hmac_sha1(void) {
  test_hmac_sha1_rfc2202_vectors();
  test_hmac_sha1_two_parts_match_one();
  test_hmac_sha1_key_block_boundary();
  test_sha1_stream_matches_one_shot();
  test_sha1_stream_million_a();
}
