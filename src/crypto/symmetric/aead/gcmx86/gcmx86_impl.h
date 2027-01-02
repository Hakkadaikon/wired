#ifndef CRYPTO_SYMMETRIC_AEAD_GCMX86_GCMX86_IMPL_H
#define CRYPTO_SYMMETRIC_AEAD_GCMX86_GCMX86_IMPL_H

/* Internal to the gcmx86*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "common/arch/simd128.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/symmetric/aead/aes/aes.h"
#include "crypto/symmetric/aead/gcmx86/gcmx86.h"

/* AES-128-GCM per NIST SP 800-38D on x86-64 AES-NI + PCLMULQDQ. The
 * instruction wrappers live in the arch adapter (simd128.h); this file is
 * only the GCM math on top of them. */

/* One SSE register: u8 lanes for load/store/XOR, u32 lanes for the GHASH
 * shift arithmetic (casts between same-size vector types reinterpret bits).
 */
typedef wired_arch_v128 gcmx86_v;

typedef wired_arch_v128w gcmx86_w;

/** A GHASH in progress (SP 800-38D 6.4): the accumulator and up to eight
 * blocks not yet folded into it. */
typedef struct {
  gcmx86_v y;    /**< accumulator Y */
  gcmx86_v b[8]; /**< waiting blocks, as GHASH operands */
  usz      n;    /**< how many wait, never 8 between calls */
} gcmx86_gh;

/* ---- gcmx86_ctr.c. A run is 128 octets. Counter blocks are byte-reversed:
 * the count is lane 0 and wraps in it. ---- */

/* XOR a run with the keystream from *c, which moves on. */
void gcmx86_ctr8(const gcmx86* x, gcmx86_w* c, const u8* in, u8* out);

/* The same, and *y takes in the run before: the octets at out - 128. */
void gcmx86_ctr8_gh(
    const gcmx86* x, gcmx86_w* c, const u8* in, u8* out, gcmx86_v* y);

/* The keystream from c for n < 128 octets. @return E(K, J0) */
gcmx86_v gcmx86_ks_tail(
    const gcmx86* x, gcmx86_w j0, gcmx86_w c, usz n, gcmx86_v ks[8]);

/* in.n < 128 octets of in XOR ks. */
void gcmx86_xor_tail(const gcmx86_v ks[8], wired_span in, u8* out);

/* ---- gcmx86_ghash.c ---- */

/* in, zero-padded to whole blocks. */
void gcmx86_gh_absorb(const gcmx86* x, gcmx86_gh* g, wired_span in);

/* None waits any more. */
void gcmx86_gh_settle(const gcmx86* x, gcmx86_gh* g);

/* The length block, then the GHASH value in wire order; XOR E(K, J0) is the
 * tag (SP 800-38D 7.1). */
gcmx86_v gcmx86_gh_tag(const gcmx86* x, gcmx86_gh* g, usz aad_n, usz ct_n);

static inline gcmx86_v gcmx86_load(const u8* p) {
  gcmx86_v v;
  for (usz i = 0; i < 16; i++) {
    v[i] = p[i];
  }
  return v;
}
static inline void gcmx86_store(u8* p, gcmx86_v v) {
  for (usz i = 0; i < 16; i++) {
    p[i] = v[i];
  }
}
/* Reverse the 16 bytes of a register (GHASH operand <-> wire order): one
 * pshufb. */
static inline gcmx86_v gcmx86_rev(gcmx86_v a) {
  static const gcmx86_v flip = {15, 14, 13, 12, 11, 10, 9, 8,
                                7,  6,  5,  4,  3,  2,  1, 0};
  return wired_arch_pshufb(a, flip);
}
/* Load n (<=16) bytes byte-reversed into a GHASH operand, zero-padded.
 * GHASH treats blocks as big-endian bit strings; reversing the bytes puts
 * them in the little-endian lane order the CLMUL math below expects. The
 * bytes go through memory: one insert per byte at a variable lane compiles
 * to a store and a reload of the whole register each (200 cycles for 12). */
static inline gcmx86_v gcmx86_load_rev(const u8* p, usz n) {
  u8 b[16] = {0};
  bytes_memcpy(b, p, n);
  return gcmx86_rev(gcmx86_load(b));
}
/* AES encrypt one block with AES-NI: rounds 1..nr-1 aesenc, nr aesenclast.
 */
static inline gcmx86_v gcmx86_aes(const gcmx86* x, gcmx86_v in) {
  gcmx86_v s = in ^ gcmx86_load(x->rk[0]);
  for (usz i = 1; i < AES_ROUNDS; i++) {
    s = wired_arch_aesenc(s, gcmx86_load(x->rk[i]));
  }
  for (usz i = AES_ROUNDS; i < x->nr; i++) {
    s = wired_arch_aesenc(s, gcmx86_load(x->rk[i])); /* AES-256: 10..13 */
  }
  return wired_arch_aesenclast(s, gcmx86_load(x->rk[x->nr]));
}
/** An unreduced sum of Karatsuba products: the low, high and middle
 * 128-bit terms, each added up over the blocks of one fold. */
typedef struct {
  gcmx86_v lo;  /**< a0 * b0 */
  gcmx86_v hi;  /**< a1 * b1 */
  gcmx86_v mid; /**< (a0 + a1) * (b0 + b1) */
} gcmx86_acc;

/* a's halves, exchanged. */
static inline gcmx86_v gcmx86_swap(gcmx86_v a) {
  wired_arch_v128q q = (wired_arch_v128q)a;
  return (gcmx86_v)(wired_arch_v128q){q[1], q[0]};
}

/* acc += a * H^(i+1). */
static inline __attribute__((always_inline)) void gcmx86_acc_mul(
    gcmx86_acc* acc, gcmx86_v a, const gcmx86* x, usz i) {
  gcmx86_v h  = gcmx86_load(x->hp[i]);
  gcmx86_v hk = (gcmx86_v)(wired_arch_v128q){x->hk[i], 0};
  acc->lo ^= WIRED_ARCH_CLMUL(a, h, 0x00);
  acc->hi ^= WIRED_ARCH_CLMUL(a, h, 0x11);
  acc->mid ^= WIRED_ARCH_CLMUL(a ^ WIRED_ARCH_VSHRB(a, 8), hk, 0x00);
}

/* Replace the low half of v, a term of the sum, by an equal one 64 bits
 * higher: x^128 = x^7 + x^2 + x + 1, bit-reflected and, as the powers of H
 * are, one bit to the left. */
static inline gcmx86_v gcmx86_fold64(gcmx86_v v) {
  wired_arch_v128q poly = {0xc200000000000000ull, 0};
  return gcmx86_swap(v) ^ WIRED_ARCH_CLMUL(v, (gcmx86_v)poly, 0x00);
}

/* The sum modulo x^128 + x^7 + x^2 + x + 1 (SP 800-38D 6.3). */
static inline gcmx86_v gcmx86_acc_reduce(const gcmx86_acc* acc) {
  gcmx86_v e  = acc->mid ^ acc->lo ^ acc->hi;
  gcmx86_v lo = acc->lo ^ WIRED_ARCH_VSHLB(e, 8);
  gcmx86_v hi = acc->hi ^ WIRED_ARCH_VSHRB(e, 8);
  return hi ^ gcmx86_fold64(gcmx86_fold64(lo));
}

#endif
