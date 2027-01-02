#ifndef HASH_SHA1_H
#define HASH_SHA1_H

#include "common/platform/sys/syscall.h"

/**
 * @file
 * FIPS 180-4 6.1 SHA-1. Used only where a protocol fixes it: the WebSocket
 * Sec-WebSocket-Accept value (RFC 6455 4.2.2) and, inside HMAC
 * (hmac_sha1.h), STUN MESSAGE-INTEGRITY (RFC 8489 14.5) and SRTP
 * authentication (RFC 3711 4.2.1). SHA-1 is broken for collision
 * resistance: never use it bare for signatures or integrity.
 */

#define SHA1_DIGEST 20 /**< digest length in bytes */
#define SHA1_BLOCK 64  /**< internal block length in bytes */

/**
 * Streaming SHA-1 state. Initialize with sha1_init(), feed with
 * sha1_update(), finish with sha1_final(). A copy of a context continues
 * independently of the original.
 */
typedef struct {
  u32 h[5];            /**< running hash state */
  u64 total;           /**< total bytes absorbed */
  u8  buf[SHA1_BLOCK]; /**< partial-block staging buffer */
  usz buf_len;         /**< bytes pending in buf, always < SHA1_BLOCK */
} sha1_ctx;

/**
 * Reset s to the initial SHA-1 state.
 *
 * @param s context to initialize
 */
void sha1_init(sha1_ctx* s);

/**
 * Absorb data[0..n) into the running hash.
 *
 * @param s    context previously initialized
 * @param data bytes to absorb (may be 0 when n is 0)
 * @param n    number of bytes at data
 */
void sha1_update(sha1_ctx* s, const u8* data, usz n);

/**
 * Finish the hash and write the digest.
 *
 * @param s   context to finalize (its state is consumed)
 * @param out receives the 20-byte digest
 */
void sha1_final(sha1_ctx* s, u8 out[SHA1_DIGEST]);

/**
 * One-shot convenience: SHA-1 digest of data[0..n).
 *
 * @param data bytes to hash
 * @param n    number of bytes at data
 * @param out  receives the 20-byte digest
 */
void sha1_digest(const u8* data, usz n, u8 out[SHA1_DIGEST]);

#endif
