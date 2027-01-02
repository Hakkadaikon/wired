#ifndef GCM_GCM_H
#define GCM_GCM_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/aead/aes/aes.h"
#include "crypto/symmetric/aead/gcmx86/gcmx86.h"

/* AES-128-GCM AEAD (NIST SP 800-38D). 96-bit nonce, 128-bit tag. This is
 * the AEAD QUIC uses for AES-based packet protection (RFC 9001 5.3). */

#define GCM_NONCE 12
#define GCM_TAG 16

/** One AEAD invocation's fixed inputs: key schedule, nonce, and AAD. */
typedef struct {
  /** Expanded AES-128 key */
  const aes128* aes;
  /** GCM_NONCE bytes */
  const u8* nonce;
  /** Additional authenticated data */
  wired_span aad;
} gcm_ctx;

/* Seal: encrypt pt and append the 16-byte tag; out receives pt.n + 16 bytes
 * (ciphertext || tag). Returns the sealed length (pt.n + GCM_TAG). */
usz gcm_seal(const gcm_ctx* g, wired_span pt, u8* out);

/* Open: ct spans ciphertext || 16-byte tag. On tag mismatch, returns 0 and
 * does NOT write plaintext. On success, writes ct.n - 16 bytes to pt and
 * returns 1. */
int gcm_open(const gcm_ctx* g, wired_span ct, u8* pt);

/** An AES-128-GCM key expanded once for many seals/opens (a TLS record
 * direction): the AES-NI context when the CPU had it at init, and the
 * scalar schedule for the software path. */
typedef struct {
  gcmx86 x;   /**< AES-NI round keys and H^1..H^n; valid when hw */
  aes128 aes; /**< scalar round keys */
  int    hw;  /**< x was built (gcmx86_supported() at init) */
} gcm_key;

/* Expand key into k, overwriting all of what k held. */
void gcm_key_init(gcm_key* k, const u8 key[16]);

/* 1 = k->x may be used: it was built, and the CPU path is still on (tests
 * force the software path through gcmx86_cached). */
int gcm_key_hw(const gcm_key* k);

/* gcm_seal under k: out receives pt.n + 16 bytes (ciphertext || tag). */
usz gcm_key_seal(
    const gcm_key* k,
    const u8       nonce[GCM_NONCE],
    wired_span     aad,
    wired_span     pt,
    u8*            out);

/* gcm_open under k: 1 and ct.n - 16 plaintext bytes in pt, or 0 with pt
 * untouched. */
int gcm_key_open(
    const gcm_key* k,
    const u8       nonce[GCM_NONCE],
    wired_span     aad,
    wired_span     ct,
    u8*            pt);

#endif
