#include "test.h"

/* An issue time (seconds) the wire tests mint and verify at. */
#define RTT_T 1000000u

/* The wire token (odcid_len || odcid || issued || HMAC) round-trips: verify
 * succeeds and hands back the embedded ODCID -- the stateless recovery the
 * server needs for the original_destination_connection_id TP (RFC 9000 7.3). */
static void test_retrytoken_wire_roundtrip(void) {
  u8 key[RETRYTOKEN_KEY];
  u8 token[RETRYTOKEN_WIRE_MAX];
  for (usz i = 0; i < RETRYTOKEN_KEY; i++) {
    key[i] = (u8)(i + 1);
  }
  const u8   addr[4]  = {192, 0, 2, 1};
  const u8   odcid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  wired_span got      = {0, 0};
  usz        n        = retrytoken_wire_make(
      key, wired_span_of(addr, 4), wired_span_of(odcid, 8), RTT_T, token);
  CHECK(n == 1 + 8 + 4 + RETRYTOKEN_LEN);
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, n), RTT_T, &got) ==
      1);
  CHECK(got.n == 8);
  for (usz i = 0; i < 8; i++) {
    CHECK(got.p[i] == odcid[i]);
  }
}

/* Tampering any input breaks verification: the HMAC, the embedded ODCID,
 * or the presenting address. */
static void test_retrytoken_wire_tamper_rejected(void) {
  u8 key[RETRYTOKEN_KEY];
  u8 token[RETRYTOKEN_WIRE_MAX];
  for (usz i = 0; i < RETRYTOKEN_KEY; i++) {
    key[i] = (u8)(i + 1);
  }
  const u8   addr[4]  = {192, 0, 2, 1};
  const u8   addr2[4] = {192, 0, 2, 2};
  const u8   odcid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  wired_span got;
  usz        n = retrytoken_wire_make(
      key, wired_span_of(addr, 4), wired_span_of(odcid, 8), RTT_T, token);
  token[n - 1] ^= 1; /* HMAC byte */
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, n), RTT_T, &got) ==
      0);
  token[n - 1] ^= 1;
  token[1] ^= 1; /* embedded ODCID byte */
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, n), RTT_T, &got) ==
      0);
  token[1] ^= 1;
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr2, 4), wired_span_of(token, n), RTT_T, &got) ==
      0);
  /* RFC 9000 17.2: a CID is at most 20 bytes; a 21-byte ODCID makes none */
  {
    const u8 long_cid[21] = {0};
    CHECK(
        retrytoken_wire_make(
            key, wired_span_of(addr, 4), wired_span_of(long_cid, 21), RTT_T,
            token) == 0);
  }
}

/* Malformed wire tokens are rejected outright: too short to hold the HMAC,
 * or an odcid_len that overruns the token or the CID cap. */
static void test_retrytoken_wire_malformed_rejected(void) {
  u8         key[RETRYTOKEN_KEY] = {0};
  u8         bad[RETRYTOKEN_WIRE_MAX];
  const u8   addr[4] = {192, 0, 2, 1};
  wired_span got;
  for (usz i = 0; i < sizeof bad; i++) {
    bad[i] = 0;
  }
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, 10), RTT_T, &got) ==
      0);
  bad[0] = 21; /* odcid_len over WIRED_MAX_CID_LEN */
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, sizeof bad), RTT_T,
          &got) == 0);
  bad[0] = 8; /* claims 8 but the token is too short to also hold the HMAC */
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, 1 + 8 + 31), RTT_T,
          &got) == 0);
}

/* Length-framing boundary: an empty token and one exactly RETRYTOKEN_LEN
 * bytes long (one short of odcid_len(1) + HMAC) are rejected before any
 * token byte is read or compared. */
static void test_retrytoken_wire_verify_rejects_short_token(void) {
  u8         key[RETRYTOKEN_KEY] = {0};
  u8         bad[RETRYTOKEN_LEN] = {0};
  const u8   addr[4]             = {192, 0, 2, 1};
  wired_span got;
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, 0), RTT_T, &got) ==
      0);
  CHECK(
      retrytoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, RETRYTOKEN_LEN),
          RTT_T, &got) == 0);
}

/* A token minted at RTT_T, verified at now (seconds). */
static int rtt_fresh_at(u32 now, usz flip) {
  u8         key[RETRYTOKEN_KEY] = {7};
  u8         token[RETRYTOKEN_WIRE_MAX];
  const u8   addr[4]  = {192, 0, 2, 1};
  const u8   odcid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  wired_span got;
  usz        n = retrytoken_wire_make(
      key, wired_span_of(addr, 4), wired_span_of(odcid, 8), RTT_T, token);
  token[flip] ^= (u8)(flip != 0);
  return retrytoken_wire_verify(
      key, wired_span_of(addr, 4), wired_span_of(token, n), now, &got);
}

/* RFC 9000 8.1.3: a Retry token is good for RETRYTOKEN_MAX_AGE_SECS from
 * its issue time and no longer; a future issue time is no better, and the
 * time is under the HMAC (byte 1 + 8 + 3 is its low byte). */
static void test_retrytoken_wire_lifetime(void) {
  CHECK(rtt_fresh_at(RTT_T, 0) == 1);
  CHECK(rtt_fresh_at(RTT_T + RETRYTOKEN_MAX_AGE_SECS, 0) == 1);
  CHECK(rtt_fresh_at(RTT_T + RETRYTOKEN_MAX_AGE_SECS + 1, 0) == 0);
  CHECK(rtt_fresh_at(RTT_T - 1, 0) == 0);
  CHECK(rtt_fresh_at(RTT_T + 1, 1 + 8 + 3) == 0); /* time 1 bumped to now */
}

/* A token verifies for the address and original DCID it was made for, and
 * not for a different address. */
void test_retrytoken(void) {
  test_retrytoken_wire_lifetime();
  test_retrytoken_wire_roundtrip();
  test_retrytoken_wire_tamper_rejected();
  test_retrytoken_wire_malformed_rejected();
  test_retrytoken_wire_verify_rejects_short_token();
  u8 key[RETRYTOKEN_KEY];
  for (usz i = 0; i < RETRYTOKEN_KEY; i++) {
    key[i] = (u8)(i + 1);
  }
  const u8 addr[4]  = {192, 0, 2, 1};
  const u8 addr2[4] = {192, 0, 2, 2};
  const u8 odcid[8] = {1, 2, 3, 4, 5, 6, 7, 8};

  retrytoken_in in  = {wired_span_of(addr, 4), wired_span_of(odcid, 8), RTT_T};
  retrytoken_in in2 = {wired_span_of(addr2, 4), wired_span_of(odcid, 8), RTT_T};

  u8 token[RETRYTOKEN_LEN];
  retrytoken_make(key, &in, token);

  CHECK(retrytoken_verify(key, &in, token) == 1);
  CHECK(retrytoken_verify(key, &in2, token) == 0);
  u8            odcid2[8] = {1, 2, 3, 4, 5, 6, 7, 9};
  retrytoken_in in_odcid2 = {
      wired_span_of(addr, 4), wired_span_of(odcid2, 8), RTT_T};
  CHECK(retrytoken_verify(key, &in_odcid2, token) == 0);
  token[0] ^= 0x01;
  CHECK(retrytoken_verify(key, &in, token) == 0);
}
