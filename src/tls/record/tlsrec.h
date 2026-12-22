#ifndef TLS_RECORD_TLSREC_H
#define TLS_RECORD_TLSREC_H

/* RFC 9846 5: the TLS 1.3 record layer over a byte stream, for
 * TLS_AES_128_GCM_SHA256 only. One tlsrec_dir per direction. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "crypto/symmetric/aead/gcm/gcm.h"

/* RFC 9846 5.1 header: type(1) legacy_record_version(2) length(2) */
#define TLSREC_HDR 5
/* RFC 9846 5.1: TLSPlaintext.length <= 2^14 */
#define TLSREC_PLAIN_MAX 16384
/* RFC 9846 5.2: TLSCiphertext.length <= 2^14 + 256 */
#define TLSREC_CT_MAX (16384 + 256)
/* RFC 9846 5.1 ContentType */
#define TLSREC_CCS 20
#define TLSREC_ALERT 21
#define TLSREC_HANDSHAKE 22
#define TLSREC_APPDATA 23
/* RFC 9846 5.5: AES-GCM seals at most 2^24.5 (~23.7M) records per key;
 * 2^24 (16,777,216) is the largest power of two below it, no float. */
#define TLSREC_SEAL_LIMIT (1ULL << 24)

/** One direction's traffic keys (RFC 9846 7.3) and its 64-bit record
 * sequence number (RFC 9846 5.3). */
typedef struct {
  u8  key[16]; /**< AES-128-GCM key */
  u8  iv[12];  /**< write IV (the per-record nonce base) */
  u64 seq;     /**< next record sequence number */
  /** key expanded once (tlsrec_keys); a zeroed dir expands it on first use
   */
  gcm_key gk;
  /** gk holds key's expansion */
  int gk_ok;
} tlsrec_dir;

/* RFC 9846 7.3: key = HKDF-Expand-Label(secret, "key", "", 16) and
 * iv = HKDF-Expand-Label(secret, "iv", "", 12) from a SHA-256 traffic
 * secret; the sequence number restarts at 0. */
void tlsrec_keys(tlsrec_dir* d, const u8 secret[32]);

/* RFC 9846 7.2: application_traffic_secret_N+1 = HKDF-Expand-Label(
 * application_traffic_secret_N, "traffic upd", "", 32) replaces secret,
 * and its key and iv (7.3) replace d's; the sequence number restarts
 * (5.3). Nothing of generation N is left. */
void tlsrec_ku_next(tlsrec_dir* d, u8 secret[32]);

/* The length of the whole record at the head of in (header included),
 * 0 when more bytes are needed, or -1 when the header declares more than
 * TLSREC_CT_MAX (record_overflow). */
i64 tlsrec_deframe(wired_span in);

/* Append pt as an unprotected record of type with legacy_record_version
 * 3.minor (RFC 9846 5.1: 0x0303 on every record, 0x0301 allowed on the
 * initial ClientHello). Returns the record length, or 0 if pt is over
 * TLSREC_PLAIN_MAX or out has no room (nothing written). */
usz tlsrec_put_plain(u8 type, u8 minor, wired_span pt, wired_obuf* out);

/* RFC 9846 5.2: append pt as a protected record whose inner content type
 * is type (no padding). Returns the record length, or 0 if pt is over
 * TLSREC_PLAIN_MAX, out has no room or d->seq has reached
 * TLSREC_SEAL_LIMIT (RFC 9846 5.5); nothing is written then. */
usz tlsrec_seal(tlsrec_dir* d, u8 type, wired_span pt, wired_obuf* out);

/* RFC 9846 5.2/5.4: open the whole record rec in place. An
 * application_data record is decrypted under d: *type is the inner
 * content type, *content the plaintext with the zero padding stripped.
 * Any other record type is returned as is (type and body, e.g. a
 * middlebox ChangeCipherSpec) for the caller to accept or reject.
 * Returns 0 on a framing, authentication, all-zero inner plaintext,
 * overflow (also an unprotected body over TLSREC_PLAIN_MAX) or sequence
 * wrap failure. d->seq advances exactly when the record authenticated, so
 * a 0 with d->seq moved is an all-zero inner plaintext (RFC 9846 5.4
 * unexpected_message), any other 0 a record that did not decrypt. */
int tlsrec_open(tlsrec_dir* d, wired_mspan rec, u8* type, wired_span* content);

#endif
