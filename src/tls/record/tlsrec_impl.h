#ifndef TLS_RECORD_TLSREC_IMPL_H
#define TLS_RECORD_TLSREC_IMPL_H

/* tlsrec internals shared by tlsrec.c (seal) and tlsrec_open.c. */

#include "crypto/symmetric/aead/gcm/gcm.h"
#include "tls/record/tlsrec.h"

/* RFC 9846 5.3: d's expanded key (built here if d was zero-filled rather
 * than keyed) and the nonce iv XOR the left-padded sequence number. */
const gcm_key* tlsrec_aead(tlsrec_dir* d, u8 nonce[GCM_NONCE]);

#endif
