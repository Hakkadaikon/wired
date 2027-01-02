#ifndef TLS_DTLS_DTLSCK_H
#define TLS_DTLS_DTLSCK_H

#include "common/bytes/span/span.h"

/* The cookies of RFC 9147 5.1 and RFC 6347 4.2.1: HMAC-SHA256 under a secret
 * of the server over the client's address and its ClientHello. The server
 * keeps nothing per client; the secret changes, and the one before it stays
 * good for as long again. */

#define DTLSCK_ADDR 32              /* longest address in a cookie */
#define DTLSCK_LIFE_MS ((u64)60000) /* a secret makes cookies for this long */

/** The secrets. One per server thread, all zero at first. */
typedef struct {
  u8  secret[2][32]; /**< the one in use and the one before it */
  u64 born;          /**< when secret[0] was made */
  int live;          /**< how many of the two are good */
} dtlsck;

/** What a cookie stands for. views: addr=caller */
typedef struct {
  wired_span addr;      /**< the client's, 1..DTLSCK_ADDR bytes */
  u8         version;   /**< 12 or 13 */
  u8         hello[32], /**< hash of the fields both ClientHellos share */
      first[32];        /**< 1.3: hash of the first ClientHello; 1.2: zero */
} dtlsck_of;

/* The cookie for of; 0 without randomness. */
int dtlsck_make(dtlsck* c, u64 now_ms, const dtlsck_of* of, u8 mac[32]);

/* 1 when mac was made for of under a secret still good. */
int dtlsck_good(dtlsck* c, u64 now_ms, const dtlsck_of* of, const u8 mac[32]);

#endif
