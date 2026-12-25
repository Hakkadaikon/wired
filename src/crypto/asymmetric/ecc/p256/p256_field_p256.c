#include "crypto/asymmetric/ecc/p256/p256_field_impl.h"

static void p256_solinas_lo(u64 a[8], const u64 c[16]);
static void p256_solinas_hi(u64 a[8], const u64 c[16]);
static void p256_bias(u64 a[8]);
static u64  p256_carry(u64 a[8]);
static void p256_fold(u64 a[8]);
static void fp_reduce_p256(p256_fe r, const u64 w[8]);

/* Solinas reduction for p256 (SP 800-186 G.1.2): with c0..c15 the 32-bit
 * words of w, w = s1 + 2s2 + 2s3 + s4 + s5 - s6 - s7 - s8 - s9 (mod p). Each
 * output word j below is that sum's column j: a signed value held in two's
 * complement (u64 arithmetic wraps, so no signed overflow or shift). */
static void p256_solinas_lo(u64 a[8], const u64 c[16]) {
  a[0] = c[0] + c[8] + c[9] - c[11] - c[12] - c[13] - c[14];
  a[1] = c[1] + c[9] + c[10] - c[12] - c[13] - c[14] - c[15];
  a[2] = c[2] + c[10] + c[11] - c[13] - c[14] - c[15];
  a[3] = c[3] + 2 * (c[11] + c[12]) + c[13] - c[15] - c[8] - c[9];
}

static void p256_solinas_hi(u64 a[8], const u64 c[16]) {
  a[4] = c[4] + 2 * (c[12] + c[13]) + c[14] - c[9] - c[10];
  a[5] = c[5] + 2 * (c[13] + c[14]) + c[15] - c[10] - c[11];
  a[6] = c[6] + 3 * c[14] + 2 * c[15] + c[13] - c[8] - c[9];
  a[7] = c[7] + 3 * c[15] + c[8] - c[10] - c[11] - c[12] - c[13];
}

/* Every word stays below 2^35 in magnitude (column sums < 8 * 2^32 plus small
 * carries), so adding 2^40 makes it non-negative and `>> 32` is then
 * floor(a / 2^32) + 256. Words 1..7 take 2^40 - 256 so that the +256 of the
 * incoming carry restores exactly 2^40; 2^40 is 0 mod 2^32, so the low 32
 * bits (the digit) are unchanged. */
static void p256_bias(u64 a[8]) {
  for (usz j = 0; j < 8; j++) {
    a[j] += (1ULL << 40) - 256;
  }
  a[0] += 256;
}

/* Normalise biased a[0..7] to 32-bit digits; returns the signed carry out of
 * a[7] (a floor division, so negative words borrow), in two's complement. */
static u64 p256_carry(u64 a[8]) {
  for (usz j = 0; j < 7; j++) {
    a[j + 1] += a[j] >> 32;
    a[j] &= 0xffffffff;
  }
  u64 t = (a[7] >> 32) - 256;
  a[7] &= 0xffffffff;
  return t;
}

/* Fold the carry t back as t * (2^256 mod p) and re-bias for the next pass,
 * with 2^256 mod p = 2^224 - 2^192 - 2^96 + 1. */
static void p256_fold(u64 a[8]) {
  u64 t = p256_carry(a);
  p256_bias(a);
  a[0] += t;
  a[3] -= t;
  a[6] -= t;
  a[7] += t;
}

/* r = w mod p, constant time. Column 7 has at most 5 positive and 4 negative
 * unit coefficients, so the column sums total (-5 * 2^256, 6 * 2^256) and the
 * first carry t has |t| <= 5; the first fold leaves (-2^227, 2^256 + 2^227),
 * so the second carry is -1, 0 or 1 and the second fold cannot carry again:
 * the value is in [0, 2^256), below 2p, and one masked subtraction finishes. */
static void fp_reduce_p256(p256_fe r, const u64 w[8]) {
  u64 c[16], a[8];
  for (usz k = 0; k < 16; k++) {
    c[k] = p256_w32(w, k);
  }
  p256_solinas_lo(a, c);
  p256_solinas_hi(a, c);
  p256_bias(a);
  p256_fold(a);
  p256_fold(a);
  (void)p256_carry(a); /* 0 by the bound above */
  for (usz i = 0; i < 4; i++) {
    r[i] = a[2 * i] | (a[2 * i + 1] << 32);
  }
  p256_fe_csub(r, r, 0, p256_p);
}

void p256_fp_mul_p(p256_fe r, const p256_fe a, const p256_fe b) {
  u64 w[8];
  p256_fe_mul_wide(w, a, b);
  fp_reduce_p256(r, w);
}

void p256_fp_sqr_p(p256_fe r, const p256_fe a) { p256_fp_mul_p(r, a, a); }

void p256_fp_reduce(p256_fe r, const p256_fe a, const p256_fe m) {
  u64 w[8];
  for (usz i = 0; i < 4; i++) {
    w[i]     = a[i];
    w[i + 4] = 0;
  }
  p256_fe_reduce_wide(r, w, m);
}

/* r = a^(m-2) mod m via square-and-multiply (Fermat); m must be prime. */
void p256_fp_inv(p256_fe r, const p256_fe a, const p256_fe m) {
  p256_fe base, e, two = {2, 0, 0, 0};
  /* e = m - 2 in plain integers (m >= 3, no wrap). */
  p256_fe_sub_raw(e, m, two);
  p256_fp_set(base, a);
  r[0] = 1;
  r[1] = r[2] = r[3] = 0;
  for (usz bit = 0; bit < 256; bit++) {
    if ((e[bit / 64] >> (bit & 63)) & 1) {
      p256_fp_mul(r, (fpab){r, base}, m);
    }
    p256_fp_sqr(base, base, m);
  }
}
