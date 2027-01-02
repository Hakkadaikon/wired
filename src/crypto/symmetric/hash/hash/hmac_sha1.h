#ifndef HASH_HMAC_SHA1_H
#define HASH_HMAC_SHA1_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/hash/hash/sha1.h"

/**
 * @file
 * RFC 2104 HMAC-SHA-1 with a 20-byte MAC, for STUN MESSAGE-INTEGRITY
 * (RFC 8489 14.5) and SRTP authentication (RFC 3711 4.2.1).
 */

/**
 * A key with both pad blocks already hashed, so each MAC skips two
 * compressions and never touches the key. Holds key-equivalent secrets:
 * wipe it with bytes_wipe() when done.
 */
typedef struct {
  sha1_ctx in;  /**< SHA-1 state after key XOR ipad */
  sha1_ctx out; /**< SHA-1 state after key XOR opad */
} hmac_sha1_key;

/**
 * Prepare k from a MAC key.
 *
 * @param k   receives the prepared key
 * @param key MAC key (any length; longer than one block is hashed first)
 */
void hmac_sha1_key_init(hmac_sha1_key* k, wired_span key);

/**
 * Compute HMAC-SHA-1(key, a || b); k stays usable.
 *
 * @param k   prepared key
 * @param a   first part of the message
 * @param b   second part of the message (may be empty)
 * @param out receives the 20-byte MAC
 */
void hmac_sha1_mac2(
    const hmac_sha1_key* k, wired_span a, wired_span b, u8 out[SHA1_DIGEST]);

/**
 * One-shot HMAC-SHA-1(key, msg).
 *
 * @param key MAC key (any length)
 * @param msg message to authenticate
 * @param out receives the 20-byte MAC
 */
void hmac_sha1(wired_span key, wired_span msg, u8 out[SHA1_DIGEST]);

#endif
