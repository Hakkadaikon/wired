#ifndef P256SIGN_SIGN_H
#define P256SIGN_SIGN_H

#include "common/platform/sys/syscall.h"

/* FIPS 186-5 Section 6.3.2 ECDSA signature generation on P-256 with the
 * RFC 6979 deterministic nonce. priv and hash are big-endian 32-byte; hash is
 * the SHA-256 digest of the message. Writes big-endian r and s, with s
 * low-S normalized (s <= n/2) for BoringSSL/RFC 6979 compatibility.
 * Per RFC 6979 Section 3.4 / FIPS 186-5 6.3.2, a candidate k that yields
 * r == 0 or s == 0 is unsuitable and the nonce generation loop draws a new
 * one. Returns 0, writing nothing, when priv is not in [1, n-1]
 * (FIPS 186-5 6.4.1); otherwise 1. */
int p256sign_sign(const u8 priv[32], const u8 hash[32], u8 r[32], u8 s[32]);

/* FIPS 186-5 6.4.1 input 2: 1 iff the big-endian 32-byte priv lies in
 * [1, n-1]. Constant-time in priv; only the verdict is public. */
int p256sign_priv_ok(const u8 priv[32]);

#endif
