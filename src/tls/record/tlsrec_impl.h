#ifndef TLS_RECORD_TLSREC_IMPL_H
#define TLS_RECORD_TLSREC_IMPL_H

/* tlsrec internals shared by tlsrec.c (seal) and tlsrec_open.c. */

#include "crypto/symmetric/aead/gcm/gcm.h"
#include "tls/record/tlsrec.h"

/* RFC 8446 5.3: d's AES-128 key schedule into *a and the nonce iv XOR the
 * left-padded sequence number. The caller wipes *a after use. */
void tlsrec_aead(const tlsrec_dir* d, aes128* a, u8 nonce[GCM_NONCE]);

#endif
