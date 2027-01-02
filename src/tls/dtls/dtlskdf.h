#ifndef TLS_DTLS_DTLSKDF_H
#define TLS_DTLS_DTLSKDF_H

#include "common/bytes/span/span.h"

/* Key derivation of both DTLS versions, over SHA-256 only: the one hash of
 * the two cipher suites this server selects. */

/* RFC 9147 5.9: HKDF-Expand-Label with the prefix "dtls13" (no trailing
 * space) where TLS 1.3 has "tls13 ". secret is 32 bytes; label a
 * NUL-terminated string of at most 32 bytes; ctx at most 32 bytes. Fills
 * okm.n bytes. */
void dtlskdf_label(
    const u8 secret[32], const char* label, wired_span ctx, wired_mspan okm);

/* RFC 9846 7.1 Derive-Secret(secret, label, M), th = Hash(M) (32 bytes),
 * or 0 for the hash of the empty string. */
void dtlskdf_derive(
    const u8 secret[32], const char* label, const u8* th, u8 out[32]);

/* RFC 9846 7.1: next = HKDF-Extract(Derive-Secret(prev, "derived", ""),
 * ikm). prev 0 starts the schedule with the Early Secret without a PSK. */
void dtlskdf_next(const u8* prev, const u8 ikm[32], u8 next[32]);

/* RFC 9846 4.5.3 verify_data under a handshake traffic secret. */
void dtlskdf_finished13(const u8 secret[32], const u8 th[32], u8 out[32]);

/* RFC 9846 7.5 exporter without a context, over the exporter secret. */
void dtlskdf_export13(
    const u8 exp_secret[32], const char* label, wired_mspan okm);

/* RFC 5246 5: PRF(secret, label, seed) = P_SHA256. seed is at most 64
 * bytes, label at most 32. Fills out.n bytes. */
void dtlskdf_prf12(
    wired_span secret, const char* label, wired_span seed, wired_mspan out);

#endif
