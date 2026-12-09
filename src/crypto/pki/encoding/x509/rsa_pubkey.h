#ifndef X509_RSA_PUBKEY_H
#define X509_RSA_PUBKEY_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 8017 A.1.1. RSAPublicKey ::= SEQUENCE { modulus INTEGER (n),
 * publicExponent INTEGER (e) }. spki_key is the BIT STRING value of an
 * rsaEncryption subjectPublicKey, leading 0x00 unused-bits octet included.
 * Views n and e (big-endian INTEGER values) into spki_key. Also validates
 * the key: n must be canonical, odd, and >= 2048 bits counted from its top
 * set bit (SP 800-131A Rev. 2 Table 2); e must be canonical, odd, and in
 * [3, 2^64). Returns 1 ok, 0 on malformed or invalid input. */
int x509_rsa_pubkey(wired_span spki_key, wired_span* n, wired_span* e);

#endif
