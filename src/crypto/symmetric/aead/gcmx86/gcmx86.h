#ifndef GCMX86_GCMX86_H
#define GCMX86_GCMX86_H

#include "common/bytes/span/span.h"

/* Hardware AES-128-GCM (NIST SP 800-38D) using x86-64 AES-NI and PCLMULQDQ
 * via the arch adapter's instruction wrappers (common/arch/x8664/simd128.h;
 * no intrinsics headers: this tree is libc-free). Same AEAD as
 * crypto/symmetric/aead/gcm (RFC 9001 5.3), roughly two orders of
 * magnitude faster per block. Callers must gate on gcmx86_supported()
 * and fall back to the scalar gcm_* path when it returns 0. */

#define GCMX86_NONCE 12
#define GCMX86_TAG 16

/**
 * Expanded AES-GCM key: nr + 1 round keys (FIPS 197 byte order, as AESENC
 * consumes them) plus the powers of the GHASH subkey.
 *
 * 16-byte aligned so the compiler may use aligned SSE loads; the accessors
 * copy byte-wise, so no additional caller-side alignment is required beyond
 * placing the struct normally (its own alignment attribute suffices).
 */
typedef struct __attribute__((aligned(16))) {
  /** Round keys 0..nr, 16 bytes each (AES-256 uses all 15). */
  u8 rk[15][16];
  /** Rounds: 10 (AES-128) or 14 (AES-256), FIPS 197 5. */
  usz nr;
  /** Powers of the GHASH subkey H = AES_K(0^128) as GHASH operands
   * (byte-reversed, times x), hp[i] = H^(i+1): up to eight blocks share a
   * reduction. */
  u8 hp[8][16];
  /** The XOR of the two halves of each hp[i], for Karatsuba products. */
  u64 hk[8];
} gcmx86;

/** 0 not yet known, 2 AES instructions present, 1 forced software path.
 * Read through gcmx86_supported(). Tests and the ct harness only: they set
 * 1 to run the constant-time software AES on a host with AES instructions,
 * and 0 to re-probe; production never writes it. */
extern int gcmx86_cached;

/* 1 when the CPU has AES-NI, PCLMULQDQ and SSSE3 (CPUID.1:ECX bits 25, 1
 * and 9), 0 otherwise. A successful probe is cached; a failed one is retried.
 */
int gcmx86_supported(void);

/** One AES-128 block under x's key (ECB): out = AES_K(in). For a QUIC
 * header-protection mask (RFC 9001 5.4.3). */
void gcmx86_ecb(const gcmx86* x, const u8 in[16], u8 out[16]);

/* Expand key into the round-key schedule and precompute H^1..H^8.
 * Call only when gcmx86_supported() returned 1. */
void gcmx86_init(gcmx86* x, const u8 key[16]);

/* Load an expanded FIPS 197 5.2 word schedule (aes128 / aes256 rk, nr = 10
 * or 14) and precompute H. Call only when gcmx86_supported() returned 1. */
void gcmx86_init_rk(gcmx86* x, const u32* rk, usz nr);

/* SubWord (FIPS 197 5.2) through aesenclast: no table lookup. */
u32 gcmx86_subword(u32 w);

/* One block, out = AES(in), under a word schedule rk of nr rounds. */
void gcmx86_aes_words(const u32* rk, usz nr, const u8 in[16], u8 out[16]);

/* Counter mode: in XOR AES(first), AES(first + 1), ... into out, where only
 * the low 32 bits count, big-endian and modulo 2^32 (SP 800-38D 6.5). in and
 * out may be the same. */
void gcmx86_ctr(const gcmx86* x, const u8 first[16], wired_span in, u8* out);

/* Seal: out receives ciphertext || 16-byte tag. Returns pt.n + 16. */
usz gcmx86_seal(
    const gcmx86* x,
    const u8      nonce[GCMX86_NONCE],
    wired_span    aad,
    wired_span    pt,
    u8*           out);

/* Open: ct spans ciphertext || 16-byte tag. On tag mismatch returns 0 and
 * writes nothing. On success writes ct.n - 16 plaintext bytes to out and
 * returns that length (an authentic empty plaintext also returns 0). */
usz gcmx86_open(
    const gcmx86* x,
    const u8      nonce[GCMX86_NONCE],
    wired_span    aad,
    wired_span    ct,
    u8*           out);

#endif
