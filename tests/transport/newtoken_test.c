#include "test.h"

static void set_key(u8 key[NEWTOKEN_KEY]) {
  for (usz i = 0; i < NEWTOKEN_KEY; i++) {
    key[i] = (u8)(i + 1);
  }
}

/* RFC 9000 8.1.3: a freshly made token verifies for the address and time it
 * was made for, and hands back the issued_at it was stamped with. */
static void test_newtoken_wire_roundtrip(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8   addr[4] = {192, 0, 2, 1};
  u8         token[NEWTOKEN_WIRE_LEN];
  u64        issued_at;
  wired_span nonce;
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, token) == 1);
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 1000,
          &issued_at, &nonce) == 1);
  CHECK(issued_at == 1000);
  CHECK(nonce.n == NEWTOKEN_NONCE);
}

/* RFC 9000 8.1.3: "ensure that ... tokens sent in NEW_TOKEN frames are
 * unique". Two tokens made for the same address at the same instant must
 * still differ (via their random nonce), so no two issued tokens collide. */
static void test_newtoken_distinct_per_call(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8 addr[4] = {192, 0, 2, 1};
  u8       t1[NEWTOKEN_WIRE_LEN], t2[NEWTOKEN_WIRE_LEN];
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, t1) == 1);
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, t2) == 1);
  int differs = 0;
  for (usz i = 0; i < NEWTOKEN_WIRE_LEN; i++) {
    if (t1[i] != t2[i]) {
      differs = 1;
    }
  }
  CHECK(differs == 1);
}

/* RFC 9000 8.1.3: tokens "SHOULD ensure that ... tokens expire". Exactly at
 * the boundary is still valid; one second past is rejected. */
static void test_newtoken_expiry_boundary(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8   addr[4] = {192, 0, 2, 1};
  u8         token[NEWTOKEN_WIRE_LEN];
  u64        issued_at;
  wired_span nonce;
  u64        t0 = 1000;
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), t0, token) == 1);

  u64 at_limit = t0 + NEWTOKEN_MAX_AGE_SECS;
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token),
          at_limit, &issued_at, &nonce) == 1);

  u64 past_limit = at_limit + 1;
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token),
          past_limit, &issued_at, &nonce) == 0);
}

/* A token presented before its own issued_at (e.g. a manipulated timestamp
 * placed in the future) is rejected too, not just an expired one. */
static void test_newtoken_future_issued_at_rejected(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8   addr[4] = {192, 0, 2, 1};
  u8         token[NEWTOKEN_WIRE_LEN];
  u64        issued_at;
  wired_span nonce;
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 5000, token) == 1);
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 4999,
          &issued_at, &nonce) == 0);
}

/* RFC 9000 8.1.4: tokens are integrity-protected -- tampering the MAC, the
 * nonce, the issued_at field, or presenting a different address all break
 * verification. */
static void test_newtoken_tamper_rejected(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8   addr[4]  = {192, 0, 2, 1};
  const u8   addr2[4] = {192, 0, 2, 2};
  u8         token[NEWTOKEN_WIRE_LEN];
  u64        issued_at;
  wired_span nonce;
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, token) == 1);

  token[NEWTOKEN_WIRE_LEN - 1] ^= 1; /* MAC byte */
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 1000,
          &issued_at, &nonce) == 0);
  token[NEWTOKEN_WIRE_LEN - 1] ^= 1;

  token[8] ^= 1; /* nonce byte */
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 1000,
          &issued_at, &nonce) == 0);
  token[8] ^= 1;

  token[0] ^= 1; /* issued_at byte */
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 1000,
          &issued_at, &nonce) == 0);
  token[0] ^= 1;

  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr2, 4), wired_span_of(token, sizeof token),
          1000, &issued_at, &nonce) == 0);
}

/* Malformed-length tokens are rejected outright. */
static void test_newtoken_malformed_rejected(void) {
  u8         key[NEWTOKEN_KEY]          = {0};
  const u8   addr[4]                    = {192, 0, 2, 1};
  u8         bad[NEWTOKEN_WIRE_LEN - 1] = {0};
  u64        issued_at;
  wired_span nonce;
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, sizeof bad), 1000,
          &issued_at, &nonce) == 0);
}

/* RFC 9000 8.1.4: replay limiting. Each token's nonce is a fresh, unique
 * identity (uniqueness proven above), so the existing single-use tracker
 * (zerortt_seen, used for 0-RTT ticket replay) applies unchanged: first
 * presentation of a token's nonce succeeds, a second presentation of the
 * same nonce is a replay. */
static void test_newtoken_replay_rejected_via_seen_nonce(void) {
  u8 key[NEWTOKEN_KEY];
  set_key(key);
  const u8   addr[4] = {192, 0, 2, 1};
  u8         token[NEWTOKEN_WIRE_LEN];
  u64        issued_at;
  wired_span nonce;
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, token) == 1);
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(token, sizeof token), 1000,
          &issued_at, &nonce) == 1);

  zerortt_seen seen;
  zerortt_seen_init(&seen);
  CHECK(zerortt_seen_check(&seen, nonce) == 1); /* first use */
  CHECK(zerortt_seen_check(&seen, nonce) == 0); /* replay */
}

/* Length framing is exact: an empty token and one byte over
 * NEWTOKEN_WIRE_LEN are rejected before the timestamp or MAC is read. */
static void test_newtoken_wire_verify_rejects_long_token(void) {
  u8         key[NEWTOKEN_KEY]          = {0};
  const u8   addr[4]                    = {192, 0, 2, 1};
  u8         bad[NEWTOKEN_WIRE_LEN + 1] = {0};
  u64        issued_at;
  wired_span nonce;
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, sizeof bad), 1000,
          &issued_at, &nonce) == 0);
  CHECK(
      newtoken_wire_verify(
          key, wired_span_of(addr, 4), wired_span_of(bad, 0), 1000, &issued_at,
          &nonce) == 0);
}

#if WIRED_PATH_SLOTS > 1
static int newtoken_opens(const u8* key, u8 last, const u8* token, usz n) {
  const u8   addr[4] = {192, 0, 2, last};
  u64        at;
  wired_span nonce;
  return newtoken_wire_verify(
      key, wired_span_of(addr, 4), wired_span_of(token, n), 1000, &at, &nonce);
}

/* RFC 10069 3.1.3: one token for several addresses, WIRED_PATH_SLOTS at most.
 * Any other length is refused, as is a changed issue time. */
static void test_newtoken_wire_add(void) {
  u8  key[NEWTOKEN_KEY], token[NEWTOKEN_WIRE_MAX + NEWTOKEN_MAC] = {0};
  u8  addr[4] = {192, 0, 2, 1};
  usz n       = NEWTOKEN_WIRE_LEN;
  set_key(key);
  CHECK(newtoken_wire_make(key, wired_span_of(addr, 4), 1000, token) == 1);
  while (n < NEWTOKEN_WIRE_MAX) {
    addr[3]++;
    n = newtoken_wire_add(key, wired_span_of(addr, 4), token, n);
  }
  CHECK(n == 56 + 32 * (WIRED_PATH_SLOTS - 1) && addr[3] == WIRED_PATH_SLOTS);
  for (u8 i = 1; i <= WIRED_PATH_SLOTS; i++) {
    CHECK(newtoken_opens(key, i, token, n) == 1);
  }
  CHECK(newtoken_opens(key, WIRED_PATH_SLOTS + 1, token, n) == 0);
  CHECK(newtoken_opens(key, 1, token, n - 1) == 0);
  CHECK(newtoken_opens(key, 1, token, NEWTOKEN_WIRE_LEN + 1) == 0);
  CHECK(newtoken_opens(key, 1, token, n + NEWTOKEN_MAC) == 0);
  token[7] ^= 1;
  CHECK(newtoken_opens(key, 2, token, n) == 0);
}
#endif

void test_newtoken(void) {
#if WIRED_PATH_SLOTS > 1
  test_newtoken_wire_add();
#endif
  test_newtoken_wire_roundtrip();
  test_newtoken_distinct_per_call();
  test_newtoken_expiry_boundary();
  test_newtoken_future_issued_at_rejected();
  test_newtoken_tamper_rejected();
  test_newtoken_malformed_rejected();
  test_newtoken_wire_verify_rejects_long_token();
  test_newtoken_replay_rejected_via_seen_nonce();
}
