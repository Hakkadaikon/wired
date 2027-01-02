#include "app/webrtc/stun/stun.h"

#include "app/webrtc/stun_vectors.h"
#include "common/bytes/crc/crc32.h"
#include "common/bytes/util/be.h"
#include "test.h"

/* The STUN codec (RFC 8489 5, 6.3, 7, 9, 14) against the RFC 5769 messages,
 * two checks captured from browsers and messages built with Python. */

static wired_span stunt_cs(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static const char stunt_rfc_pwd[] = "VOkJxbRl1RmTxUk/WvJxBt";
static const char stunt_ice_pwd[] = "0123456789abcdefghijklmn";

static const u8 stunt_txid[STUN_TXID] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
                                         0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab};

static const rtcaddr stunt_v4 = {{203, 0, 113, 7}, 54321, 0};
static const rtcaddr stunt_v6 = {
    {0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33,
     0x44, 0x55, 0x66, 0x77},
    32853,
    1};

/* RFC 5769 2.1-2.3: request, IPv4 and IPv6 response; padded with spaces,
 * which count into the MAC but not the value (8489-034, 040, 043). */
static void test_stun_rfc5769_short_term(void) {
  static const char* const m[3] = {
      STUNV_5769_REQ, STUNV_5769_V4, STUNV_5769_V6};
  static const u16 type[3] = {
      STUN_BINDING_REQUEST, STUN_BINDING_SUCCESS, STUN_BINDING_SUCCESS};
  for (usz i = 0; i < 3; i++) {
    u8         b[STUNV_MAX];
    wired_span dg = stunv_hex(b, m[i]);
    CHECK(stun_ok(dg));
    CHECK(stun_type(dg) == type[i]);
    CHECK(stun_txid(dg)[0] == 0xb7 && stun_txid(dg)[11] == 0xae);
    CHECK(stun_mac_type(dg) == STUN_MESSAGE_INTEGRITY);
    CHECK(stun_mac_ok(dg, stunt_cs(stunt_rfc_pwd)));
    CHECK(!stun_mac_ok(dg, stunt_cs("VOkJxbRl1RmTxUk/WvJxBT")));
  }
}

/* RFC 5769 2.4: long-term key, nul padding, no FINGERPRINT, so the message
 * is sound but not one of ours (8489-010). Key = MD5(user:realm:pass). */
static void test_stun_rfc5769_long_term(void) {
  static const u8 key[16] = {0xe8, 0xca, 0x7a, 0xd5, 0x9d, 0x5e, 0xb0, 0x51,
                             0x8e, 0x31, 0x29, 0x11, 0xd2, 0xda, 0xb2, 0xa9};
  u8              b[STUNV_MAX];
  wired_span      dg = stunv_hex(b, STUNV_5769_LT);
  CHECK(stun_wellformed(dg));
  CHECK(!stun_fingerprint_ok(dg));
  CHECK(!stun_ok(dg));
  CHECK(stun_mac_ok(dg, wired_span_of(key, sizeof key)));
}

/* Real checks: 0xc057 and ICE-CONTROLLING are comprehension-optional
 * (8489-012), only Firefox nominates here (8445-024). */
static void test_stun_browser_requests(void) {
  static const char* const m[2] = {STUNV_CHROME, STUNV_FIREFOX};
  const wired_span         pwd  = stunt_cs("pppppppppppppppppppppppp");
  for (int i = 0; i < 2; i++) {
    u8         b[STUNV_MAX];
    wired_span dg = stunv_hex(b, m[i]), ours;
    CHECK(stun_ok(dg));
    CHECK(stun_type(dg) == STUN_BINDING_REQUEST);
    CHECK(stun_peek_ufrag(dg, &ours) && bytes_span_eq(ours, stunt_cs("uuuu")));
    CHECK(stun_mac_ok(dg, pwd));
    CHECK(!stun_mac_ok(dg, stunt_cs("ppppppppppppppppppppppp")));
    CHECK(!stun_has_unknown(dg));
    CHECK(stun_has(dg, STUN_PRIORITY, 4));
    CHECK(stun_has(dg, STUN_ICE_CONTROLLING, 8));
    CHECK(!stun_has(dg, STUN_ICE_CONTROLLED, 8));
    CHECK(stun_has(dg, STUN_USE_CANDIDATE, 0) == i);
  }
}

/* 8489-008, 035, 043: every one-bit error and every cut is noticed. */
static void test_stun_rejects_any_damage(void) {
  u8         b[STUNV_MAX];
  wired_span dg = stunv_hex(b, STUNV_CHROME);
  for (usz i = 0; i < 8 * dg.n; i++) {
    b[i / 8] ^= (u8)(1 << i % 8);
    CHECK(!stun_ok(dg));
    b[i / 8] ^= (u8)(1 << i % 8);
  }
  for (usz n = 0; n < dg.n; n++) {
    CHECK(!stun_wellformed(wired_span_of(b, n)));
  }
  CHECK(!stun_wellformed(wired_span_of(b, dg.n + 4)));
  CHECK(!stun_wellformed(wired_span_of(0, 0)));
}

/* A header announcing exactly n - STUN_HDR octets of attributes. */
static wired_span stunt_header(u8* b, usz n) {
  static const u8 cookie[4] = {0x21, 0x12, 0xa4, 0x42};
  bytes_memset(b, 0, n);
  be_put_be16(b, STUN_BINDING_REQUEST);
  be_put_be16(b + 2, (u16)(n - STUN_HDR));
  bytes_memcpy(b + 4, cookie, 4);
  return wired_span_of(b, n);
}

/* 8489-001, 003, 006: header fields one by one. */
static void test_stun_header_rules(void) {
  static u8  b[STUN_MSG_MAX + 4];
  u8         odd[STUN_HDR + 2]; /* no whole attribute header fits */
  wired_span dg = stunt_header(b, STUN_HDR);
  CHECK(stun_wellformed(dg));
  CHECK(!stun_ok(dg));
  b[0] = 0x40;
  CHECK(!stun_wellformed(dg));
  b[0] = 0x80;
  CHECK(!stun_wellformed(dg));
  b[0] = 0;
  b[7] = 0x43;
  CHECK(!stun_wellformed(dg));
  b[7] = 0x42;
  b[3] = 4;
  CHECK(!stun_wellformed(dg));
  CHECK(!stun_wellformed(stunt_header(odd, sizeof odd)));
  CHECK(stun_wellformed(stunt_header(b, STUN_MSG_MAX)));
  CHECK(!stun_wellformed(stunt_header(b, STUN_MSG_MAX + 4)));
}

/* 8489-033, 035: a value may end with the message, not one octet later;
 * padding counts. */
static void test_stun_attribute_bounds(void) {
  static const struct {
    u16 len;
    int ok;
  } c[] = {{0, 0}, {4, 0}, {5, 1}, {8, 1}, {9, 0}, {12, 0}, {0xffff, 0}};
  for (usz i = 0; i < sizeof c / sizeof c[0]; i++) {
    u8         b[STUN_HDR + 12];
    wired_span dg = stunt_header(b, sizeof b);
    be_put_be16(b + STUN_HDR, 0x8022);
    be_put_be16(b + STUN_HDR + 2, c[i].len);
    /* lengths 0 and 4 leave a second attribute whose length is too big */
    b[STUN_HDR + 6] = b[STUN_HDR + 10] = 0xff;
    CHECK(stun_wellformed(dg) == c[i].ok);
  }
}

/* 8489-002: the first two octets are the type. */
static void test_stun_type_reads_header(void) {
  u8         b[STUN_HDR];
  wired_span dg = stunt_header(b, sizeof b);
  b[1]          = 0x11;
  CHECK(stun_type(dg) == 0x0011);
  b[0] = 0x3f;
  CHECK(stun_type(dg) == 0x3f11);
}

/* One message in the making, on the stack of the calling test. */
typedef struct {
  u8         b[STUN_MSG_MAX];
  wired_obuf o;
  stun_w     w;
} stunt_msg;

static void stunt_open(stunt_msg* m, u16 type) {
  m->o = obuf_of(m->b, sizeof m->b);
  stun_w_open(&m->w, &m->o, type, stunt_txid);
}

static wired_span stunt_close(stunt_msg* m) {
  CHECK(stun_w_close(&m->w));
  return wired_span_of(m->b, m->o.len);
}

/* 8489-036: of two attributes the first counts. */
static void test_stun_first_duplicate_counts(void) {
  stunt_msg  m;
  stun_attr  a;
  wired_span dg;
  stunt_open(&m, STUN_BINDING_REQUEST);
  stun_w_attr(&m.w, STUN_USERNAME, stunt_cs("one:x"));
  stun_w_attr(&m.w, STUN_USERNAME, stunt_cs("two:x"));
  dg = stunt_close(&m);
  CHECK(stun_ok(dg));
  CHECK(stun_find(dg, STUN_USERNAME, &a));
  CHECK(bytes_span_eq(a.v, stunt_cs("one:x")));
  CHECK(!stun_find(dg, STUN_PRIORITY, &a));
}

/* CVE-2026-49475: an attribute of another size than its type has is not
 * there. */
static void test_stun_has_exact_size_only(void) {
  static const u8 v[12];
  for (usz n = 0; n <= sizeof v; n++) {
    stunt_msg  m;
    wired_span dg;
    stunt_open(&m, STUN_BINDING_REQUEST);
    stun_w_attr(&m.w, STUN_ICE_CONTROLLED, wired_span_of(v, n));
    stun_w_attr(&m.w, STUN_USE_CANDIDATE, wired_span_of(v, n));
    dg = stunt_close(&m);
    CHECK(stun_has(dg, STUN_ICE_CONTROLLED, 8) == (n == 8));
    CHECK(stun_has(dg, STUN_USE_CANDIDATE, 0) == (n == 0));
  }
}

/* 8489-022, 023: what follows the integrity attribute, of either kind, is
 * not there, FINGERPRINT aside. */
static void test_stun_ignores_after_integrity(void) {
  static const u16 mac[2] = {STUN_MESSAGE_INTEGRITY, STUN_INTEGRITY_SHA256};
  for (usz i = 0; i < 2; i++) {
    stunt_msg  m;
    wired_span dg;
    stunt_open(&m, STUN_BINDING_REQUEST);
    stun_w_attr(&m.w, STUN_PRIORITY, stunt_cs("abcd"));
    stun_w_mac(&m.w, mac[i], stunt_cs(stunt_ice_pwd));
    stun_w_attr(&m.w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
    stun_w_attr(&m.w, 0x7001, wired_span_of(0, 0));
    dg = stunt_close(&m);
    CHECK(stun_ok(dg));
    CHECK(stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
    CHECK(stun_has(dg, STUN_PRIORITY, 4));
    CHECK(!stun_has(dg, STUN_USE_CANDIDATE, 0));
    CHECK(!stun_has_unknown(dg));
  }
}

/* The same with the two integrity attributes around an attribute: only what
 * both would protect counts, in either order. */
static void test_stun_two_macs_protect_their_overlap(void) {
  static const u16 mac[2] = {STUN_MESSAGE_INTEGRITY, STUN_INTEGRITY_SHA256};
  for (usz i = 0; i < 2; i++) {
    stunt_msg  m;
    wired_span dg;
    stunt_open(&m, STUN_BINDING_REQUEST);
    stun_w_mac(&m.w, mac[i], stunt_cs(stunt_ice_pwd));
    stun_w_attr(&m.w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
    stun_w_mac(&m.w, mac[1 - i], stunt_cs(stunt_ice_pwd));
    dg = stunt_close(&m);
    CHECK(stun_mac_type(dg) == STUN_INTEGRITY_SHA256);
    CHECK(stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
    CHECK(!stun_has(dg, STUN_USE_CANDIDATE, 0));
  }
}

/* 8489-027: with both present a wrong SHA256 is not rescued by a right
 * SHA1. */
static void test_stun_no_fallback_to_sha1(void) {
  stunt_msg  m;
  wired_span dg;
  stunt_open(&m, STUN_BINDING_REQUEST);
  stun_w_mac(&m.w, STUN_MESSAGE_INTEGRITY, stunt_cs(stunt_ice_pwd));
  stun_w_mac(&m.w, STUN_INTEGRITY_SHA256, stunt_cs("another"));
  dg = stunt_close(&m);
  CHECK(stun_ok(dg));
  CHECK(!stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
}

/* 8489-041 against Python's hmac; 8489-042: 32 octets, no truncation. */
static void test_stun_sha256_integrity(void) {
  u8         b[STUNV_MAX];
  wired_span dg = stunv_hex(b, STUNV_ICE_REQ256);
  stunt_msg  m;
  stun_attr  a;
  CHECK(stun_ok(dg));
  CHECK(stun_mac_type(dg) == STUN_INTEGRITY_SHA256);
  CHECK(stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
  stunt_open(&m, STUN_BINDING_REQUEST);
  stun_w_mac(&m.w, STUN_INTEGRITY_SHA256, stunt_cs(stunt_ice_pwd));
  dg = stunt_close(&m);
  CHECK(stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
  a.v = wired_span_of(m.b + STUN_HDR + 4, 32);
  for (usz n = 0; n < 32; n += 16) {
    stunt_msg t;
    stunt_open(&t, STUN_BINDING_REQUEST);
    stun_w_attr(&t.w, STUN_INTEGRITY_SHA256, bytes_sub(a.v, 0, n));
    CHECK(!stun_mac_ok(stunt_close(&t), stunt_cs(stunt_ice_pwd)));
  }
}

static void test_stun_no_integrity(void) {
  stunt_msg  m;
  wired_span dg;
  stunt_open(&m, STUN_BINDING_REQUEST);
  dg = stunt_close(&m);
  CHECK(stun_ok(dg));
  CHECK(stun_mac_type(dg) == 0);
  CHECK(!stun_mac_ok(dg, stunt_cs(stunt_ice_pwd)));
}

/* 8489-044: a FINGERPRINT with the right value that an attribute follows
 * does not count. */
static void test_stun_fingerprint_must_be_last(void) {
  u8         b[STUN_HDR + 12];
  wired_span dg = stunt_header(b, sizeof b);
  be_put_be16(b + STUN_HDR, STUN_FINGERPRINT);
  be_put_be16(b + STUN_HDR + 2, 4);
  be_put_be32(
      b + STUN_HDR + 4, crc32_ieee(wired_span_of(b, STUN_HDR)) ^ 0x5354554e);
  be_put_be16(b + STUN_HDR + 8, 0x8022);
  CHECK(stun_wellformed(dg));
  CHECK(!stun_fingerprint_ok(dg));
  be_put_be16(b + 2, 8);
  be_put_be32(
      b + STUN_HDR + 4, crc32_ieee(wired_span_of(b, STUN_HDR)) ^ 0x5354554e);
  CHECK(stun_ok(wired_span_of(b, STUN_HDR + 8)));
}

/* 8489-012, 013, 014: where the two ranges meet, and a known attribute in
 * the wrong message. */
static void test_stun_unknown_attribute_ranges(void) {
  static const struct {
    u16 type;
    int unknown;
  } c[] = {{0x0000, 1},        {STUN_XOR_MAPPED_ADDRESS, 0},
           {0x0014, 1},        {0x001e, 1},
           {STUN_PRIORITY, 0}, {0x7fff, 1},
           {0x8000, 0},        {0xffff, 0}};
  for (usz i = 0; i < sizeof c / sizeof c[0]; i++) {
    stunt_msg m;
    stunt_open(&m, STUN_BINDING_REQUEST);
    stun_w_attr(&m.w, c[i].type, stunt_cs("x"));
    CHECK(stun_has_unknown(stunt_close(&m)) == c[i].unknown);
  }
}

/* The ufrag lookup of an arbitrary USERNAME in a message of type. */
static int stunt_peek(u16 type, wired_span user, usz* n) {
  stunt_msg  m;
  wired_span ours = {0, 0};
  int        r;
  stunt_open(&m, type);
  stun_w_attr(&m.w, STUN_USERNAME, user);
  r  = stun_peek_ufrag(stunt_close(&m), &ours);
  *n = ours.n;
  return r;
}

/* 8445-016, 8489-039: two values around the first colon, up to 763
 * octets; only from a Binding request. */
static void test_stun_peek_ufrag(void) {
  static u8  big[763];
  u8         b[STUNV_MAX];
  usz        n;
  wired_span dg = stunv_hex(b, STUNV_5769_LT);
  bytes_memset(big, 'u', sizeof big);
  big[700] = ':';
  CHECK(stunt_peek(STUN_BINDING_REQUEST, stunt_cs("ab:cd:e"), &n) && n == 2);
  CHECK(stunt_peek(STUN_BINDING_REQUEST, wired_span_of(big, 763), &n));
  CHECK(n == 700);
  CHECK(!stunt_peek(STUN_BINDING_REQUEST, stunt_cs("abcd"), &n));
  CHECK(!stunt_peek(STUN_BINDING_REQUEST, stunt_cs(""), &n));
  CHECK(!stunt_peek(STUN_BINDING_SUCCESS, stunt_cs("ab:cd"), &n));
  CHECK(!stunt_peek(0x0011, stunt_cs("ab:cd"), &n));
  CHECK(!stun_peek_ufrag(dg, &dg));
  CHECK(!stun_peek_ufrag(wired_span_of(0, 0), &dg));
}

static int stunt_is(const stunt_msg* m, const char* hex) {
  u8 b[STUNV_MAX];
  return bytes_span_eq(wired_span_of(m->b, m->o.len), stunv_hex(b, hex));
}

/* 8489-016, 017, 037, 038, 040, 043, 044: success replies octet for octet. */
static void test_stun_writes_success(void) {
  stunt_msg m;
  stunt_open(&m, STUN_BINDING_SUCCESS);
  stun_w_xaddr(&m.w, &stunt_v4);
  stun_w_mac(&m.w, STUN_MESSAGE_INTEGRITY, stunt_cs(stunt_ice_pwd));
  CHECK(stun_w_close(&m.w) && stunt_is(&m, STUNV_ICE_OK4));
  stunt_open(&m, STUN_BINDING_SUCCESS);
  stun_w_xaddr(&m.w, &stunt_v6);
  stun_w_mac(&m.w, STUN_MESSAGE_INTEGRITY, stunt_cs(stunt_ice_pwd));
  CHECK(stun_w_close(&m.w) && stunt_is(&m, STUNV_ICE_OK6));
  stunt_open(&m, STUN_BINDING_SUCCESS);
  stun_w_xaddr(&m.w, &stunt_v4);
  stun_w_mac(&m.w, STUN_INTEGRITY_SHA256, stunt_cs(stunt_ice_pwd));
  CHECK(stun_w_close(&m.w) && stunt_is(&m, STUNV_ICE_OK256));
}

/* RFC 5769 2.2, 2.3: the same transaction's XOR-MAPPED-ADDRESS values. */
static void test_stun_xaddr_matches_rfc5769(void) {
  static const rtcaddr     v4   = {{192, 0, 2, 1}, 32853, 0};
  const rtcaddr*           a[2] = {&v4, &stunt_v6};
  static const char* const h[2] = {STUNV_5769_V4, STUNV_5769_V6};
  for (usz i = 0; i < 2; i++) {
    u8         b[STUNV_MAX];
    wired_span dg = stunv_hex(b, h[i]);
    stunt_msg  m;
    stun_attr  want, got;
    m.o = obuf_of(m.b, sizeof m.b);
    stun_w_open(&m.w, &m.o, STUN_BINDING_SUCCESS, stun_txid(dg));
    stun_w_xaddr(&m.w, a[i]);
    CHECK(stun_find(dg, STUN_XOR_MAPPED_ADDRESS, &want));
    CHECK(stun_find(stunt_close(&m), STUN_XOR_MAPPED_ADDRESS, &got));
    CHECK(bytes_span_eq(want.v, got.v));
  }
}

/* 8489-018, 034, 045, 046: an error with three unknown types, so both
 * values need zero padding. */
static void test_stun_writes_error(void) {
  stunt_msg  rq, m;
  wired_span dg;
  stunt_open(&rq, STUN_BINDING_REQUEST);
  stun_w_attr(&rq.w, 0x0003, stunt_cs("x"));
  stun_w_attr(&rq.w, 0x8022, stunt_cs("x"));
  stun_w_attr(&rq.w, 0x7001, stunt_cs(""));
  stun_w_attr(&rq.w, 0x0014, stunt_cs("realm"));
  dg = stunt_close(&rq);
  bytes_memset(m.b, 0xee, sizeof m.b);
  stunt_open(&m, STUN_BINDING_ERROR);
  stun_w_error(&m.w, 420, "Unknown Attribute");
  stun_w_unknown(&m.w, dg);
  stun_w_mac(&m.w, STUN_MESSAGE_INTEGRITY, stunt_cs(stunt_ice_pwd));
  CHECK(stun_w_close(&m.w) && stunt_is(&m, STUNV_ICE_420));
}

/* Any capacity below the size fails as a whole and writes nothing past
 * it. */
static void test_stun_write_overflow(void) {
  for (usz cap = 0; cap <= 64; cap++) {
    u8         b[65];
    wired_obuf o = obuf_of(b, cap);
    stun_w     w;
    b[cap] = 0x5a;
    stun_w_open(&w, &o, STUN_BINDING_SUCCESS, stunt_txid);
    stun_w_xaddr(&w, &stunt_v4);
    stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, stunt_cs(stunt_ice_pwd));
    CHECK(stun_w_close(&w) == (cap == 64));
    CHECK(o.len == (cap == 64 ? 64u : 0u));
    CHECK(b[cap] == 0x5a);
  }
}

/* STUN_MSG_MAX holds whatever room the caller has. */
static void test_stun_write_message_max(void) {
  static const u8 v[STUN_MSG_MAX];
  const usz       most = STUN_MSG_MAX - STUN_HDR - 4 - 8; /* FINGERPRINT */
  u8              b[STUN_MSG_MAX + 100];
  wired_obuf      o = obuf_of(b, sizeof b);
  stun_w          w;
  stun_w_open(&w, &o, STUN_BINDING_SUCCESS, stunt_txid);
  stun_w_attr(&w, 0x8022, wired_span_of(v, most));
  CHECK(stun_w_close(&w) && o.len == STUN_MSG_MAX);
  stun_w_open(&w, &o, STUN_BINDING_SUCCESS, stunt_txid);
  stun_w_attr(&w, 0x8022, wired_span_of(v, most + 1));
  CHECK(!stun_w_close(&w) && o.len == 0);
}

void test_stun(void) {
  test_stun_rfc5769_short_term();
  test_stun_rfc5769_long_term();
  test_stun_browser_requests();
  test_stun_rejects_any_damage();
  test_stun_header_rules();
  test_stun_attribute_bounds();
  test_stun_type_reads_header();
  test_stun_first_duplicate_counts();
  test_stun_has_exact_size_only();
  test_stun_ignores_after_integrity();
  test_stun_two_macs_protect_their_overlap();
  test_stun_no_fallback_to_sha1();
  test_stun_sha256_integrity();
  test_stun_no_integrity();
  test_stun_fingerprint_must_be_last();
  test_stun_unknown_attribute_ranges();
  test_stun_peek_ufrag();
  test_stun_writes_success();
  test_stun_xaddr_matches_rfc5769();
  test_stun_writes_error();
  test_stun_write_overflow();
  test_stun_write_message_max();
}
