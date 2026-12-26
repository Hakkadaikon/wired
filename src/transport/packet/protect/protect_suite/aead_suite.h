#ifndef PROTECT_SUITE_AEAD_SUITE_H
#define PROTECT_SUITE_AEAD_SUITE_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/aead/gcmx86/gcmx86.h"

/* RFC 9001 5.3: per-suite AEAD seal/open for QUIC packet protection. The
 * 12-byte nonce is iv XOR (path ID || pn), RFC 10069 2.4; path 0 is RFC
 * 9001's. 0x1301 uses AES-128-GCM,
 * 0x1302 AES-256-GCM, 0x1303 ChaCha20-Poly1305. key is 16 bytes for
 * AES-128, 32 for AES-256 and ChaCha; iv is 12 bytes in every case. */

/** Protection inputs shared by seal and open: the cipher suite, AEAD key/iv,
 * the packet number (for the nonce), and the header bytes used as AAD.
 * Build one on the stack per packet and pass it by pointer. */
typedef struct {
  u16        suite;
  const u8*  key;
  const u8*  iv;
  u64        pn;
  wired_span aad;
  /** key already expanded for AES-NI (xkeys_aead), or 0. Set only for
   * TLS_AES_128_GCM_SHA256; the call then skips the AES key schedule. */
  const gcmx86* x;
  /** RFC 10069 2.4: the path the packet belongs to, part of the nonce. 0
   * without multipath and in every long header packet. */
  u32 path_id;
} aead_suite_op;

/* Seal pt into out as ciphertext followed by the 16-byte tag. Returns the
 * total written length (pt.n + 16), or 0 on an unknown suite. */
usz aead_suite_seal(const aead_suite_op* op, wired_span pt, u8* out);

/* Open ct (ct.n ciphertext bytes followed by a 16-byte tag) into pt.
 * Returns ct.n on success, 0 on tag mismatch or unknown suite. */
usz aead_suite_open(const aead_suite_op* op, wired_span ct, u8* pt);

#endif
