#include "crypto/asymmetric/rsa/pss.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"

#define PSS_MAX_EM 512

/* Count of leftmost bits in the top octet that RFC 8017 9.1.2 requires zero. */
static usz pss_top_zero_bits(usz em_len, usz em_bits) {
  return 8 * em_len - em_bits;
}

/* maskedDB length = em_len - hLen - 1. */
static usz pss_db_len(usz em_len, usz hash_len) {
  return em_len - hash_len - 1;
}

/* RFC 8017 9.1.2 step 6: leftmost bits of maskedDB must be zero. */
static int pss_top_bits_clear(u8 top, usz zero_bits) {
  return (top & (0xff << (8 - zero_bits))) == 0;
}

/* DB = maskedDB XOR MGF(H, len) then clear the leftmost zero_bits (steps
 * 7-9). The sizes were checked by pss_sizes_bad, so MGF1 cannot refuse. */
static void pss_unmask_db(
    wired_mspan db, const u8* h, usz zero_bits, const rsa_pss_cfg* c) {
  u8 mask[PSS_MAX_EM] = {0};
  (void)rsa_mgf1(c->h, (wired_span){h, c->h.len}, (wired_mspan){mask, db.n});
  for (usz i = 0; i < db.n; i++) {
    db.p[i] ^= mask[i];
  }
  db.p[0] &= (u8)(0xff >> zero_bits);
}

/* RFC 8017 9.1.2 step 10: PS (zeros) then 0x01 before the salt. */
static int pss_padding_ok(const u8* db, usz db_len, usz salt_len) {
  usz one = db_len - salt_len - 1;
  for (usz i = 0; i < one; i++) {
    if (db[i] != 0x00) {
      return 0;
    }
  }
  return db[one] == 0x01;
}

/* H' = Hash(0x00*8 || mHash || salt); compare to H (steps 12-14). */
static int pss_hprime_eq(
    const u8* mhash, wired_span salt, const u8* h, const rsa_pss_cfg* c) {
  u8  m[8 + PSS_MAX_EM] = {0};
  u8  hp[RSA_DIGEST_MAX];
  usz hl = c->h.len;
  bytes_memcpy(m + 8, mhash, hl);
  bytes_memcpy(m + 8 + hl, salt.p, salt.n);
  c->h.fn(m, 8 + hl + salt.n, hp);
  return ct_diffn(hp, h, hl) == 0;
}

/* hLen in [1, RSA_DIGEST_MAX] (0 wraps above it) and mHash is hLen long. */
static int pss_digest_ok(wired_span mhash, const rsa_pss_cfg* c) {
  return mhash.n == c->h.len && c->h.len - 1 < RSA_DIGEST_MAX;
}

/* FIPS 186-5 5.4(g): 0 <= sLen <= hLen. */
static int pss_salt_ok(const rsa_pss_cfg* c) { return c->salt_len <= c->h.len; }

/* RFC 8017 9.1.2 step 3: emLen >= hLen + sLen + 2, without wrapping. */
static int pss_room_ok(usz em_len, const rsa_pss_cfg* c) {
  return pss_salt_ok(c) && em_len >= c->h.len + 2 &&
         em_len - c->h.len - 2 >= c->salt_len;
}

/* Reject inputs that cannot form a valid PSS encoding under c. */
static int pss_sizes_bad(usz em_len, wired_span mhash, const rsa_pss_cfg* c) {
  if (em_len > PSS_MAX_EM || !pss_digest_ok(mhash, c)) {
    return 1;
  }
  return !pss_room_ok(em_len, c);
}

/* RFC 8017 9.1.2 step 5: split maskedDB and H, unmask DB into db. em_db is
 * EM trimmed to the maskedDB length; returns H (= em_db.p + em_db.n). */
static const u8* pss_recover_db(
    wired_span em_db, u8* db, usz zero_bits, const rsa_pss_cfg* c) {
  for (usz i = 0; i < em_db.n; i++) {
    db[i] = em_db.p[i];
  }
  pss_unmask_db((wired_mspan){db, em_db.n}, em_db.p + em_db.n, zero_bits, c);
  return em_db.p + em_db.n;
}

/* RFC 8017 9.1.2 steps 3-6: sizes, trailer 0xbc and the cleared top bits. */
static int pss_prefix_bad(
    wired_span em, usz em_bits, wired_span mhash, const rsa_pss_cfg* c) {
  if (pss_sizes_bad(em.n, mhash, c)) {
    return 1;
  }
  if (em.p[em.n - 1] != 0xbc) {
    return 1;
  }
  return !pss_top_bits_clear(em.p[0], pss_top_zero_bits(em.n, em_bits));
}

/* DB recovered and padding/hash-checked (steps 7-14). 1 if consistent.
 * em_db is EM trimmed to the maskedDB length. */
static int pss_db_consistent(
    wired_span em_db, usz zero_bits, const u8* mhash, const rsa_pss_cfg* c) {
  u8         db[PSS_MAX_EM] = {0};
  const u8*  h              = pss_recover_db(em_db, db, zero_bits, c);
  wired_span salt           = {db + em_db.n - c->salt_len, c->salt_len};
  if (!pss_padding_ok(db, em_db.n, c->salt_len)) {
    return 0;
  }
  return pss_hprime_eq(mhash, salt, h, c);
}

int emsa_pss_verify(
    wired_span em, usz em_bits, wired_span mhash, const rsa_pss_cfg* cfg) {
  if (pss_prefix_bad(em, em_bits, mhash, cfg)) {
    return 0;
  }
  usz db_len    = pss_db_len(em.n, cfg->h.len);
  usz zero_bits = pss_top_zero_bits(em.n, em_bits);
  return pss_db_consistent((wired_span){em.p, db_len}, zero_bits, mhash.p, cfg);
}
