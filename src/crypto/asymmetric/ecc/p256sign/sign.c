#include "crypto/asymmetric/ecc/p256sign/sign.h"

#include "common/bytes/util/bytes.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/asymmetric/ecc/p256/p256_point.h"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed.h"
#include "crypto/asymmetric/ecc/p256sign/rfc6979.h"

/* FIPS 186-5 Section 6.3.2 (deterministic per-message secret number). */
/* FIPS 186-5 6.4.1 step 10: k and k^-1 (and values derived from k or d)
 * are destroyed. */

/* Counts fixed-base multiplies so a test can pin "one signature, one mul_g"
 * (the RFC 6979 suitability pass must not be recomputed by the signer). */
static usz ps_mulg_count;

/* r = (k*G).x mod n, via the fixed-base G table. Returns 1 if r != 0.
 * Constant-time: k*G == infinity yields x = 0, so r == 0 covers it. */
static int ps_compute_r(p256_fe r, const u8 kb[32]) {
  p256_fe x, y;
  ps_mulg_count++;
  (void)p256fixed_mul_g(x, y, kb);
  p256_fp_reduce_n(r, x);
  bytes_wipe64(x, sizeof x);
  bytes_wipe64(y, sizeof y);
  return p256_fp_is_zero(r) ^ 1;
}

/* s = k^-1 * sum mod n, with sum = (e + r*d) mod n from the caller. */
static void ps_compute_s(p256_fe s, const u8 kb[32], const p256_fe sum) {
  p256_fe k, kinv;
  p256_fp_from_be(k, kb);
  mont_inv(kinv, k, &p256_mont_n); /* k^-1 mod n, fast Montgomery */
  p256_fp_mul_n(s, (fpab){kinv, sum});
  bytes_wipe64(k, sizeof k);
  bytes_wipe64(kinv, sizeof kinv);
}

/* Low-S (RFC 6979 / BoringSSL): replace s with min(s, n - s) so s <= n/2.
 * Constant-time: which of the two was taken would tell k from -k. */
static void ps_low_s(p256_fe s) {
  p256_fe ns;
  p256_fp_sub(ns, (fpab){p256_n, s}, p256_n);
  p256_fp_cmov(s, ns, p256_fp_lt(ns, s));
}

/* Context threaded through the RFC 6979 candidate callback: the digest and
 * private key in, plus the r, s of the accepted candidate out, so the signer
 * reuses them instead of paying the fixed-base multiply twice. */
typedef struct {
  const u8* hash;
  const u8* priv;
  p256_fe   rv;
  p256_fe   sv;
} ps_ctx;

/* RFC 6979 Section 3.4 / FIPS 186-5 6.3.2: a candidate k is suitable only
 * if it yields both r != 0 and s != 0; otherwise the generation loop must
 * draw a new k. Stores r, s in the context for the caller to reuse.
 * Branch-free: s is computed even when r == 0, and the verdict is combined
 * at the end. */
static int ps_k_suitable(const u8 kb[32], void* vctx) {
  ps_ctx* c = (ps_ctx*)vctx;
  p256_fe e, eh, d, rd, sum;
  int     rok = ps_compute_r(c->rv, kb);
  p256_fp_from_be(eh, c->hash);
  p256_fp_reduce_n(e, eh);
  p256_fp_from_be(d, c->priv);
  p256_fp_mul_n(rd, (fpab){c->rv, d});
  p256_fp_add(sum, (fpab){e, rd}, p256_n);
  ps_compute_s(c->sv, kb, sum);
  bytes_wipe64(e, sizeof e);
  bytes_wipe64(eh, sizeof eh);
  bytes_wipe64(d, sizeof d);
  bytes_wipe64(rd, sizeof rd);
  bytes_wipe64(sum, sizeof sum);
  return rok & (p256_fp_is_zero(c->sv) ^ 1);
}

/* FIPS 186-5 6.4.1 input 2: d in [1, n-1], the same range keygen accepts. */
int p256sign_priv_ok(const u8 priv[32]) { return p256_keygen_accept(priv); }

int p256sign_sign(const u8 priv[32], const u8 hash[32], u8 r[32], u8 s[32]) {
  u8     kb[32];
  ps_ctx ctx = {hash, priv, {0}, {0}};
  /* FIPS 186-5 6.4.1; App. A.3.3 int2octets(d) also needs d < n. */
  if (!p256sign_priv_ok(priv)) {
    return 0;
  }
  p256sign_k_retry(priv, hash, kb, ps_k_suitable, &ctx);
  ps_low_s(ctx.sv);
  p256_fp_to_be(r, ctx.rv);
  p256_fp_to_be(s, ctx.sv);
  /* (r, s) is the published signature: public by design. */
  p256_ct_public(r, 32);
  p256_ct_public(s, 32);
  bytes_wipe(kb, sizeof kb);
  return 1;
}
