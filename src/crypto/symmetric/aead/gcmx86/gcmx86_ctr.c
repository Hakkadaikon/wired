#include "crypto/symmetric/aead/gcmx86/gcmx86_impl.h"

#define GCMX86_INLINE static inline __attribute__((always_inline))

/* Counter mode (SP 800-38D 6.5), eight blocks per AES pass: a round takes 3
 * to 8 cycles and up to two start per cycle, so fewer independent blocks
 * leave the AES units idle. */

/* One round for all eight blocks before the next round of any. */
GCMX86_INLINE void gcmx86_aes8_round(const u8* rk, gcmx86_v s[8]) {
  gcmx86_v k = gcmx86_load(rk);
  for (usz i = 0; i < 8; i++) {
    s[i] = wired_arch_aesenc(s[i], k);
  }
}

/* AddRoundKey with rk[0]. */
GCMX86_INLINE void gcmx86_aes8_first(const gcmx86* x, gcmx86_v s[8]) {
  gcmx86_v k = gcmx86_load(x->rk[0]);
  for (usz i = 0; i < 8; i++) {
    s[i] ^= k;
  }
}

/* From round 9 on; the last one has no MixColumns. */
GCMX86_INLINE void gcmx86_aes8_end(const gcmx86* x, gcmx86_v s[8]) {
  gcmx86_v k = gcmx86_load(x->rk[x->nr]);
  for (usz r = 9; r < x->nr; r++) {
    gcmx86_aes8_round(x->rk[r], s);
  }
  for (usz i = 0; i < 8; i++) {
    s[i] = wired_arch_aesenclast(s[i], k);
  }
}

GCMX86_INLINE void gcmx86_aes8(const gcmx86* x, gcmx86_v s[8]) {
  gcmx86_aes8_first(x, s);
#pragma clang loop unroll(full)
  for (usz r = 1; r < 9; r++) {
    gcmx86_aes8_round(x->rk[r], s);
  }
  gcmx86_aes8_end(x, s);
}

/* The next eight counter blocks. */
GCMX86_INLINE void gcmx86_count8(gcmx86_w* c, gcmx86_v s[8]) {
  for (u32 i = 0; i < 8; i++) {
    s[i] = gcmx86_rev((gcmx86_v)(*c + (gcmx86_w){i, 0, 0, 0}));
  }
  *c += (gcmx86_w){8, 0, 0, 0};
}

GCMX86_INLINE void gcmx86_xor8(const gcmx86_v s[8], const u8* in, u8* out) {
  for (usz i = 0; i < 8; i++) {
    gcmx86_store(out + 16 * i, gcmx86_load(in + 16 * i) ^ s[i]);
  }
}

void gcmx86_ctr8(const gcmx86* x, gcmx86_w* c, const u8* in, u8* out) {
  gcmx86_v s[8];
  gcmx86_count8(c, s);
  gcmx86_aes8(x, s);
  gcmx86_xor8(s, in, out);
}

/* One multiplication after each of the rounds 1 to 8: a CPU does not look
 * far enough ahead to overlap a whole AES pass with the hash after it. */
void gcmx86_ctr8_gh(
    const gcmx86* x, gcmx86_w* c, const u8* in, u8* out, gcmx86_v* y) {
  gcmx86_acc acc = {{0}, {0}, {0}};
  gcmx86_v   s[8], first = *y;
  const u8*  ct = out - 128;
  gcmx86_count8(c, s);
  gcmx86_aes8_first(x, s);
#pragma clang loop unroll(full)
  for (usz i = 0; i < 8; i++) {
    gcmx86_aes8_round(x->rk[i + 1], s);
    gcmx86_acc_mul(
        &acc, first ^ gcmx86_rev(gcmx86_load(ct + 16 * i)), x, 7 - i);
    first = (gcmx86_v){0};
  }
  *y = gcmx86_acc_reduce(&acc);
  gcmx86_aes8_end(x, s);
  gcmx86_xor8(s, in, out);
}

/* J0 takes the lane of the eighth block when that one is not needed. */
gcmx86_v gcmx86_ks_tail(
    const gcmx86* x, gcmx86_w j0, gcmx86_w c, usz n, gcmx86_v ks[8]) {
  gcmx86_v j = gcmx86_rev((gcmx86_v)j0);
  gcmx86_count8(&c, ks);
  if (n > (usz)7 * 16) {
    gcmx86_aes8(x, ks);
    return gcmx86_aes(x, j);
  }
  ks[7] = j;
  gcmx86_aes8(x, ks);
  return ks[7];
}

void gcmx86_xor_tail(const gcmx86_v ks[8], wired_span in, u8* out) {
  usz off = 0;
  for (; off + 16 <= in.n; off += 16) {
    gcmx86_store(out + off, gcmx86_load(in.p + off) ^ *ks++);
  }
  for (usz i = 0; off + i < in.n; i++) {
    out[off + i] = in.p[off + i] ^ (*ks)[i];
  }
}

void gcmx86_ctr(const gcmx86* x, const u8 first[16], wired_span in, u8* out) {
  gcmx86_w c   = (gcmx86_w)gcmx86_rev(gcmx86_load(first));
  usz      off = 0;
  gcmx86_v ks[8];
  for (; off + 128 <= in.n; off += 128) {
    gcmx86_ctr8(x, &c, in.p + off, out + off);
  }
  gcmx86_count8(&c, ks);
  gcmx86_aes8(x, ks);
  gcmx86_xor_tail(ks, wired_span_of(in.p + off, in.n - off), out + off);
}
