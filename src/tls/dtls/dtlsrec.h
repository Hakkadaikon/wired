#ifndef TLS_DTLS_DTLSREC_H
#define TLS_DTLS_DTLSREC_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/aead/gcm/gcm.h"

/* The DTLS record layer: RFC 6347 4.1 (1.2, AES-128-GCM of RFC 5288) and
 * RFC 9147 4 (1.3, TLS_AES_128_GCM_SHA256) under one reader and one
 * writer. It keeps no handshake state; which epoch may carry what is the
 * caller's decision. */

enum {
  DTLSREC_CCS   = 20,
  DTLSREC_ALERT = 21,
  DTLSREC_HS    = 22,
  DTLSREC_APP   = 23,
  DTLSREC_ACK   = 26
};

/* Undecided (plaintext only), then the negotiated version. */
enum { DTLSREC_MODE_NONE, DTLSREC_MODE_12, DTLSREC_MODE_13 };

#define DTLSREC_HDR 13 /* DTLSPlaintext and every 1.2 record */
/* Most bytes a record adds to its content: 13 + the 8-byte explicit nonce
 * + the 16-byte tag (1.2; 1.3 adds 5 + 1 + 16). */
#define DTLSREC_OVERHEAD (DTLSREC_HDR + 8 + GCM_TAG)

/* Failed opens under one key before it must go (RFC 9147 4.5.3). */
#define DTLSREC_BAD_MAX ((u64)1 << 36)

/** Replay window (RFC 9147 4.5.1, RFC 6347 4.1.2.6): the 64 sequence
 * numbers that end at top-1. */
typedef struct {
  u64 top;  /**< 1 + the highest number seen, 0: none */
  u64 bits; /**< bit i: number top-1-i was seen */
} dtlsrec_win;

/** One direction's keys of one epoch. */
typedef struct {
  gcm_key     aead; /**< content encryption key */
  aes128      sn;   /**< 1.3: record number encryption (RFC 9147 4.2.3) */
  u8          iv[GCM_NONCE]; /**< 1.2: the 4-byte salt, then zeros */
  u64         epoch;         /**< epoch the keys are for */
  u64         seq;           /**< next to send */
  dtlsrec_win win;           /**< received */
  u64         bad;           /**< received and not authentic */
  int         live;          /**< 0: no keys here */
} dtlsrec_key;

/** All keys of a connection. An epoch lives in slot epoch & 1, so the
 * current epoch and the one before it (or after, during a key update) are
 * both held and a third replaces the oldest. */
typedef struct {
  dtlsrec_key rx[2], /**< to open what we receive, by epoch & 1 */
      tx[2];         /**< to seal what we send, by epoch & 1 */
  u64 seq0;          /**< next plaintext (epoch 0) record to send */
  int mode;          /**< DTLSREC_MODE_* */
} dtlsrec;

/** One received record; body is its content, decrypted in place. */
typedef struct {
  u8         type;  /**< content type */
  u64        epoch; /**< 0: it was not protected */
  u64        seq;   /**< its number within the epoch */
  wired_span body;  /**< the content, without padding */
} dtlsrec_rec;

int  dtlsrec_win_fresh(const dtlsrec_win* w, u64 seq);
void dtlsrec_win_mark(dtlsrec_win* w, u64 seq);

/* RFC 9147 4.2.2: the sequence number nearest to expect whose low bits
 * (8 or 16) are low. */
u64 dtlsrec_seq_near(u64 expect, u64 low, unsigned bits);

/* RFC 9147 4.2.3, 5.9: install the keys of a 1.3 traffic secret. */
void dtlsrec_key13(dtlsrec_key slot[2], const u8 secret[32], u64 epoch);
/* RFC 5288 3: install the epoch 1 keys of a 1.2 connection. */
void dtlsrec_key12(dtlsrec_key slot[2], const u8 key[16], const u8 salt[4]);

enum { DTLSREC_STOP, DTLSREC_SKIP, DTLSREC_GOT };

/* Read the record at dg.p[*at] and step *at past it. DTLSREC_GOT filled
 * *out; DTLSREC_SKIP dropped this record (not authentic, replayed, epoch
 * without keys, type that cannot be); DTLSREC_STOP means the rest of the
 * datagram has no readable boundary. */
int dtlsrec_read(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out);

/* Write one record of body under epoch at out, which has body.n +
 * DTLSREC_OVERHEAD bytes of room. *seq receives its number. Returns its
 * length, or 0 when the epoch has no keys or no number left. */
usz dtlsrec_write(
    dtlsrec* r, u64 epoch, u8 type, wired_span body, u8* out, u64* seq);

/* 1 when a receive key has met the forgery limit of RFC 9147 4.5.3. */
int dtlsrec_worn(const dtlsrec* r);

#endif
