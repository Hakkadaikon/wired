#include "app/webrtc/stun/stun_srv.h"

#include "app/webrtc/stun_vectors.h"
#include "common/bytes/util/tokbucket.h"
#include "test.h"

/* The basic STUN server (RFC 8489 12). The expected answers were built with
 * Python from RFC 8489 5 and 14.2, not with the codec under test. */

#define STSRV_TX "a0a1a2a3a4a5a6a7a8a9aaab"
#define STSRV_REQ "000100002112a442" STSRV_TX

static const rtcaddr stsrv_v4 = {{203, 0, 113, 7}, 54321, 0};
static const rtcaddr stsrv_v6 = {
    {0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33,
     0x44, 0x55, 0x66, 0x77},
    32853,
    1};

/* 1 when the request hex from a is answered with exactly want ("" = none,
 * and out left empty). */
static int stsrv_is(const rtcaddr* a, const char* req, const char* want) {
  u8         in[STUNV_MAX], w[STUNV_MAX], b[STUN_SRV_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  wired_span e = stunv_hex(w, want);
  o.len        = 7; /* what out held does not count */
  return stun_srv_reply(a, stunv_hex(in, req), &o) == (e.n > 0) &&
         bytes_span_eq(wired_span_of(b, o.len), e);
}

/* 14.2: 20 octets in, 32 (IPv4) or 44 (IPv6) out. */
static void test_stun_srv_answers_address(void) {
  CHECK(stsrv_is(
      &stsrv_v4, STSRV_REQ,
      "0101000c2112a442" STSRV_TX "002000080001f523ea12d545"));
  CHECK(stsrv_is(
      &stsrv_v6, STSRV_REQ,
      "010100182112a442" STSRV_TX
      "002000140002a1470113a9fab295f4dba4b48494ecfcccdc"));
}

/* A browser's own gathering request may carry comprehension-optional
 * attributes (SOFTWARE 0x8022, FINGERPRINT 0x8028). */
static void test_stun_srv_optional_attributes_ok(void) {
  CHECK(stsrv_is(
      &stsrv_v4, "000100082112a442" STSRV_TX "8022000461626364",
      "0101000c2112a442" STSRV_TX "002000080001f523ea12d545"));
}

static void test_stun_srv_silent(void) {
  static const char* const dg[] = {
      "",
      "000100002112a442a0a1a2a3a4a5a6a7a8a9aa",       /* 19 octets */
      STSRV_REQ "00",                                 /* trailing octet */
      "000100002112a443" STSRV_TX,                    /* no cookie (5) */
      "0001000000000000" STSRV_TX,                    /* RFC 3489 */
      "800100002112a442" STSRV_TX,                    /* top bits */
      "000100042112a442" STSRV_TX,                    /* length past end */
      "000100042112a442" STSRV_TX "80220004",         /* value past end */
      "010100002112a442" STSRV_TX,                    /* success */
      "011100002112a442" STSRV_TX,                    /* error */
      "001100002112a442" STSRV_TX,                    /* indication */
      "000300002112a442" STSRV_TX,                    /* TURN Allocate */
      "000100082112a442" STSRV_TX "0003000400000006", /* CHANGE-REQUEST */
      "000100082112a442" STSRV_TX "0006000461623a63", /* USERNAME */
      "000100042112a442" STSRV_TX "00080000",         /* an integrity */
      STUNV_CHROME,                                   /* an ICE check */
      STUNV_FIREFOX,
      STUNV_ICE_REQ256,
  };
  for (usz i = 0; i < sizeof dg / sizeof dg[0]; i++) {
    CHECK(stsrv_is(&stsrv_v4, dg[i], ""));
  }
}

/* An answer is never itself answered: no loop between two servers. */
static void test_stun_srv_ignores_its_own_answer(void) {
  CHECK(stsrv_is(
      &stsrv_v4, "0101000c2112a442" STSRV_TX "002000080001f523ea12d545", ""));
}

static void test_stun_srv_no_room(void) {
  for (usz cap = 0; cap < 32; cap++) {
    u8         in[STUNV_MAX], b[STUN_SRV_MAX];
    wired_obuf o = obuf_of(b, cap);
    CHECK(!stun_srv_reply(&stsrv_v4, stunv_hex(in, STSRV_REQ), &o));
    CHECK(o.len == 0);
  }
}

static u32 stsrv_take_all(tokbucket* b, u64 now, u32 per_s, u32 burst) {
  u32 n = 0;
  while (n < 1000 && tokbucket_take(b, now, per_s, burst)) {
    n++;
  }
  return n;
}

static void test_tokbucket_rate_and_burst(void) {
  tokbucket b = {0};
  CHECK(stsrv_take_all(&b, 50000, STUN_SRV_PER_S, STUN_SRV_PER_S) == 200);
  CHECK(!tokbucket_take(&b, 50004, 200, 200));
  CHECK(tokbucket_take(&b, 50005, 200, 200)); /* one per 5 ms */
  CHECK(!tokbucket_take(&b, 50005, 200, 200));
  CHECK(stsrv_take_all(&b, 50105, 200, 200) == 20);
  /* idle for long: the burst, no more, and no overflow */
  CHECK(stsrv_take_all(&b, ~(u64)0, 200, 200) == 200);
  /* a clock that went back adds nothing and does not stop the refill */
  CHECK(!tokbucket_take(&b, 5, 200, 200));
  b = (tokbucket){0};
  CHECK(stsrv_take_all(&b, 9000, 4, 8) == 8);
  CHECK(!tokbucket_take(&b, 9249, 4, 8) && tokbucket_take(&b, 9250, 4, 8));
}

/* One second of a flood lets at most burst + rate through. */
static void test_tokbucket_flood(void) {
  tokbucket b = {0};
  u32       n = 0;
  for (u64 t = 100000; t < 101000; t++) {
    for (u32 i = 0; i < 5; i++) {
      n += (u32)tokbucket_take(&b, t, 200, 200);
    }
  }
  CHECK(n == 200 + 199);
}

void test_stun_srv(void) {
  test_stun_srv_answers_address();
  test_stun_srv_optional_attributes_ok();
  test_stun_srv_silent();
  test_stun_srv_ignores_its_own_answer();
  test_stun_srv_no_room();
  test_tokbucket_rate_and_burst();
  test_tokbucket_flood();
}
