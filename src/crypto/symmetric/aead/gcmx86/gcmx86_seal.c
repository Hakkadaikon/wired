#include "crypto/symmetric/aead/gcmx86/gcmx86_impl.h"

/* AES-GCM over one packet (SP 800-38D 7.1, 7.2): runs of eight blocks, then
 * one run for what is left and the block that masks the tag. */

/* The counter block J0 = nonce || 0x00000001, byte-reversed. */
static gcmx86_w gcmx86_j0(const u8 nonce[GCMX86_NONCE]) {
  gcmx86_w w = (gcmx86_w)gcmx86_load_rev(nonce, GCMX86_NONCE);
  w[0]       = 1;
  return w;
}

/* j0 moved on by n blocks. */
static gcmx86_w gcmx86_j0_plus(gcmx86_w j0, usz n) {
  return j0 + (gcmx86_w){(u32)n, 0, 0, 0};
}

/* Encrypt the whole runs, n octets; each run hashes the one before, and the
 * last one's ciphertext is left to hash. @return what is hashed */
static usz gcmx86_seal_runs(
    const gcmx86* x, gcmx86_w j0, gcmx86_gh* g, wired_span pt, u8* out) {
  gcmx86_w c   = gcmx86_j0_plus(j0, 1);
  usz      off = 128;
  if (pt.n == 0) {
    return 0;
  }
  gcmx86_ctr8(x, &c, pt.p, out);
  gcmx86_gh_settle(x, g);
  for (; off < pt.n; off += 128) {
    gcmx86_ctr8_gh(x, &c, pt.p + off, out + off, &g->y);
  }
  return off - 128;
}

/* Encrypt the last octets, fewer than a run. @return the tag's mask */
static gcmx86_v gcmx86_seal_rest(
    const gcmx86* x, gcmx86_w j0, wired_span pt, u8* out) {
  usz      runs = pt.n & ~(usz)127;
  gcmx86_v ks[8];
  gcmx86_v ej0 =
      gcmx86_ks_tail(x, j0, gcmx86_j0_plus(j0, 1 + runs / 16), pt.n - runs, ks);
  gcmx86_xor_tail(ks, wired_span_of(pt.p + runs, pt.n - runs), out + runs);
  return ej0;
}

usz gcmx86_seal(
    const gcmx86* x,
    const u8      nonce[GCMX86_NONCE],
    wired_span    aad,
    wired_span    pt,
    u8*           out) {
  gcmx86_w   j0   = gcmx86_j0(nonce);
  gcmx86_gh  g    = {.n = 0};
  wired_span runs = wired_span_of(pt.p, pt.n & ~(usz)127);
  gcmx86_v   ej0;
  usz        at;
  gcmx86_gh_absorb(x, &g, aad);
  at  = gcmx86_seal_runs(x, j0, &g, runs, out);
  ej0 = gcmx86_seal_rest(x, j0, pt, out);
  gcmx86_gh_absorb(x, &g, wired_span_of(out + at, pt.n - at));
  gcmx86_store(out + pt.n, gcmx86_gh_tag(x, &g, aad.n, pt.n) ^ ej0);
  return pt.n + GCMX86_TAG;
}

/* The tag of ct, without its mask. */
static gcmx86_v gcmx86_open_hash(
    const gcmx86* x, wired_span aad, wired_span ct) {
  gcmx86_gh g = {.n = 0};
  gcmx86_gh_absorb(x, &g, aad);
  gcmx86_gh_absorb(x, &g, ct);
  return gcmx86_gh_tag(x, &g, aad.n, ct.n);
}

/* Decrypt: the whole runs, then the rest with the keystream ks. */
static void gcmx86_open_text(
    const gcmx86*  x,
    gcmx86_w       j0,
    const gcmx86_v ks[8],
    wired_span     ct,
    u8*            out) {
  gcmx86_w c    = gcmx86_j0_plus(j0, 1);
  usz      runs = ct.n & ~(usz)127;
  for (usz off = 0; off < runs; off += 128) {
    gcmx86_ctr8(x, &c, ct.p + off, out + off);
  }
  gcmx86_xor_tail(ks, wired_span_of(ct.p + runs, ct.n - runs), out + runs);
}

/* A pass for the hash and one for the decryption: nothing is decrypted
 * before the tag is known to match. */
usz gcmx86_open(
    const gcmx86* x,
    const u8      nonce[GCMX86_NONCE],
    wired_span    aad,
    wired_span    ct,
    u8*           out) {
  gcmx86_w   j0 = gcmx86_j0(nonce);
  gcmx86_v   ks[8], ej0;
  u8         want[16];
  wired_span body;
  if (ct.n < GCMX86_TAG) {
    return 0;
  }
  body = wired_span_of(ct.p, ct.n - GCMX86_TAG);
  ej0  = gcmx86_ks_tail(
      x, j0, gcmx86_j0_plus(j0, 1 + body.n / 128 * 8), body.n % 128, ks);
  gcmx86_store(want, gcmx86_open_hash(x, aad, body) ^ ej0);
  if (ct_diff16(want, ct.p + body.n) != 0) {
    return 0; /* reject: leave out untouched */
  }
  gcmx86_open_text(x, j0, ks, body, out);
  return body.n;
}
