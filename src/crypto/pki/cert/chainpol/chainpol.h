#ifndef CHAINPOL_H
#define CHAINPOL_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 9846 4.5.1.2: the policy an operator's own certificate chain
 * chain[0..n) (leaf first) must meet before the server serves it. The leaf's
 * keyUsage, when present, asserts digitalSignature, and every certificate
 * is signed with SHA-256, SHA-384 or SHA-512 (ECDSA, RSA PKCS#1 or
 * RSASSA-PSS) or with Ed25519; SHA-1, SHA-224 and unknown algorithms are
 * refused. Trust anchor exception: the LAST certificate, when its issuer
 * equals its subject, is not validated as part of the chain and may carry
 * any algorithm; a self-issued certificate elsewhere is checked like any
 * other. n == 0 (no external chain) is 1. Returns 1 when the chain meets
 * the policy, else 0 (an unparseable certificate included). */
int chainpol_ok(const wired_span* chain, usz n);

#endif
