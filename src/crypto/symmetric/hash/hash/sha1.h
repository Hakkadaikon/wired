#ifndef HASH_SHA1_H
#define HASH_SHA1_H

#include "common/platform/sys/syscall.h"

/**
 * @file
 * FIPS 180-4 6.1 SHA-1, one-shot. Used only to compute the WebSocket
 * Sec-WebSocket-Accept value (RFC 6455 4.2.2); SHA-1 is broken for
 * collision resistance and must not be used for signatures or integrity.
 */

#define SHA1_DIGEST 20 /**< digest length in bytes */

/**
 * SHA-1 digest of data[0..n), for Sec-WebSocket-Accept only.
 *
 * @param data bytes to hash
 * @param n    number of bytes at data
 * @param out  receives the 20-byte digest
 */
void sha1_digest(const u8* data, usz n, u8 out[SHA1_DIGEST]);

#endif
