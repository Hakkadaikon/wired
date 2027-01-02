#include "tls/dtls/dtlsck.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/platform/rng/rng.h"
#include "crypto/symmetric/hash/hash/hmac.h"

/* ---- the secrets ---- */

/* A new secret; the one in use, if there is one, becomes the one before. */
static int dtlsck_renew(dtlsck* c, u64 born) {
  u8 s[32];
  if (!rng_bytes(s, sizeof s)) {
    return 0;
  }
  bytes_memcpy(c->secret[1], c->secret[0], 32);
  bytes_memcpy(c->secret[0], s, 32);
  bytes_wipe(s, sizeof s);
  c->born = born;
  c->live = c->live ? 2 : 1;
  return 1;
}

/* Time for the next secret, which then counts from when the last one ended:
 * no cookie is good for more than two lives. */
static int dtlsck_follow(dtlsck* c, u64 age) {
  return age < DTLSCK_LIFE_MS || dtlsck_renew(c, c->born + DTLSCK_LIFE_MS);
}

/* Bring the secrets up to now; 0 without randomness. */
static int dtlsck_turn(dtlsck* c, u64 now) {
  u64 age = now - c->born;
  if (!c->live || age >= 2 * DTLSCK_LIFE_MS) {
    c->live = 0;
    return dtlsck_renew(c, now);
  }
  return dtlsck_follow(c, age);
}

/* ---- the code ---- */

/* version(1) | length of addr(1) | addr, zeros | hello | first: every field
 * at a fixed place, so that no two cookies stand for the same bytes. */
static void dtlsck_mac(const u8 secret[32], const dtlsck_of* of, u8 mac[32]) {
  u8 b[2 + DTLSCK_ADDR + 64] = {of->version, (u8)of->addr.n};
  bytes_memcpy(b + 2, of->addr.p, of->addr.n);
  bytes_memcpy(b + 2 + DTLSCK_ADDR, of->hello, 32);
  bytes_memcpy(b + 2 + DTLSCK_ADDR + 32, of->first, 32);
  hmac_sha256(wired_span_of(secret, 32), wired_span_of(b, sizeof b), mac);
}

int dtlsck_make(dtlsck* c, u64 now_ms, const dtlsck_of* of, u8 mac[32]) {
  if (!dtlsck_turn(c, now_ms)) {
    return 0;
  }
  dtlsck_mac(c->secret[0], of, mac);
  return 1;
}

static int dtlsck_any(const dtlsck* c, const dtlsck_of* of, const u8 mac[32]) {
  u8  want[32];
  int ok = 0;
  for (int i = 0; i < c->live; i++) {
    dtlsck_mac(c->secret[i], of, want);
    ok |= ct_diff32(want, mac) == 0;
  }
  return ok;
}

int dtlsck_good(dtlsck* c, u64 now_ms, const dtlsck_of* of, const u8 mac[32]) {
  return dtlsck_turn(c, now_ms) && dtlsck_any(c, of, mac);
}
