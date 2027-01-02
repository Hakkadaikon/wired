#include "crypto/symmetric/aead/gcmx86/gcmx86_impl.h"

/* GHASH (SP 800-38D 6.4), up to eight blocks per reduction. The AAD, the
 * ciphertext's end and the length block share the last folds, so a short
 * packet needs one or two. Every branch depends on lengths only, never on
 * the bytes. */

/* The waiting n (1..8) blocks in one reduction, as gcmx86_gh_fold8 does for
 * whole blocks in place: the first meets H^n. */
static void gcmx86_gh_fold(const gcmx86* x, gcmx86_gh* g) {
  gcmx86_acc acc = {{0}, {0}, {0}};
  g->b[0] ^= g->y;
  for (usz i = 0; i < g->n; i++) {
    gcmx86_acc_mul(&acc, g->b[i], x, g->n - 1 - i);
  }
  g->y = gcmx86_acc_reduce(&acc);
  g->n = 0;
}

void gcmx86_gh_settle(const gcmx86* x, gcmx86_gh* g) {
  if (g->n) {
    gcmx86_gh_fold(x, g);
  }
}

/* One more block waits; eight are folded at once. */
static void gcmx86_gh_push(const gcmx86* x, gcmx86_gh* g, gcmx86_v blk) {
  g->b[g->n++] = blk;
  if (g->n == 8) {
    gcmx86_gh_fold(x, g);
  }
}

/* Eight whole blocks at p, with none waiting, in one reduction:
 * Y' = (Y ^ X1) * H^8 ^ X2 * H^7 ^ ... ^ X8 * H.
 * The carry-less products are added before the one shift and reduction.
 * Both are linear over GF(2), so the sum reduces to what eight chained
 * Y = (Y ^ X) * H steps give, and the multiplies do not wait on each
 * other. */
static gcmx86_v gcmx86_gh_fold8(const gcmx86* x, gcmx86_v y, const u8* p) {
  gcmx86_acc acc = {{0}, {0}, {0}};
  gcmx86_acc_mul(&acc, y ^ gcmx86_rev(gcmx86_load(p)), x, 7);
  for (usz i = 1; i < 8; i++) {
    gcmx86_acc_mul(&acc, gcmx86_rev(gcmx86_load(p + 16 * i)), x, 7 - i);
  }
  return gcmx86_acc_reduce(&acc);
}

/* The octets of in that go in groups of eight blocks. A single group joins
 * what waits already: settling costs a reduction. */
static usz gcmx86_gh_runs_n(const gcmx86_gh* g, usz n) {
  usz least = g->n ? 256 : 128;
  return n < least ? 0 : n & ~(usz)127;
}

static void gcmx86_gh_runs(const gcmx86* x, gcmx86_gh* g, const u8* p, usz n) {
  if (n) {
    gcmx86_gh_settle(x, g);
  }
  for (usz off = 0; off < n; off += 128) {
    g->y = gcmx86_gh_fold8(x, g->y, p + off);
  }
}

void gcmx86_gh_absorb(const gcmx86* x, gcmx86_gh* g, wired_span in) {
  usz off = gcmx86_gh_runs_n(g, in.n);
  gcmx86_gh_runs(x, g, in.p, off);
  for (; off + 16 <= in.n; off += 16) {
    gcmx86_gh_push(x, g, gcmx86_rev(gcmx86_load(in.p + off)));
  }
  if (off < in.n) {
    gcmx86_gh_push(x, g, gcmx86_load_rev(in.p + off, in.n - off));
  }
}

/* The length block [len(A)]64 || [len(C)]64 in bits (SP 800-38D 7.1) as a
 * GHASH operand: byte-reversed, the ciphertext length is the low half. */
static gcmx86_v gcmx86_gh_lens(usz aad_n, usz ct_n) {
  u64      a = (u64)aad_n * 8, c = (u64)ct_n * 8;
  gcmx86_w w = {(u32)c, (u32)(c >> 32), (u32)a, (u32)(a >> 32)};
  return (gcmx86_v)w;
}

gcmx86_v gcmx86_gh_tag(const gcmx86* x, gcmx86_gh* g, usz aad_n, usz ct_n) {
  gcmx86_gh_push(x, g, gcmx86_gh_lens(aad_n, ct_n));
  gcmx86_gh_settle(x, g);
  return gcmx86_rev(g->y);
}
