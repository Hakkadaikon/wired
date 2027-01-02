#ifndef TLS_DTLS_DTLSREC_IMPL_H
#define TLS_DTLS_DTLSREC_IMPL_H

/* Internal to the dtlsrec*.c pieces. */

#include "tls/dtls/dtlsrec.h"

#define DTLSREC_SEQ_MAX (((u64)1 << 48) - 1)
#define DTLSREC_VERSION 0xfefd /* legacy_record_version, DTLS 1.2 */

/* The unified header 001CSLEE (RFC 9147 4). */
#define DTLSREC13_C 0x10
#define DTLSREC13_S 0x08
#define DTLSREC13_L 0x04

/* Nonce of both versions: iv with the 64-bit seq XORed into its tail. */
void dtlsrec_nonce(const dtlsrec_key* k, u64 seq, u8 nonce[GCM_NONCE]);
/* The live key of epoch, or 0. */
dtlsrec_key* dtlsrec_find(dtlsrec_key slot[2], u64 epoch);

/* 1 when the number takes two bytes. */
static inline usz dtlsrec_wide13(u8 first) { return first >> 3 & 1; }

/* The header at p (n bytes left in the datagram): sets the header and
 * ciphertext lengths. 0 with a connection ID, which was never negotiated
 * and so cannot be skipped (RFC 9147 9.1), or when it does not fit. */
int dtlsrec_lengths13(const u8* p, usz n, usz* hdr, usz* ct);

int dtlsrec_read13(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out);
int dtlsrec_read12(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out);
/* Both take the key's next number, already checked against the limit. */
usz  dtlsrec_seal13(dtlsrec_key* k, u8 type, wired_span body, u8* out);
usz  dtlsrec_seal12(dtlsrec_key* k, u8 type, wired_span body, u8* out);
void dtlsrec_hdr12(u8* out, u8 type, u64 epoch_seq, usz len);

#endif
