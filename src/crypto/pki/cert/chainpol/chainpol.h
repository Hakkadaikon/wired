#ifndef CHAINPOL_H
#define CHAINPOL_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* One-line reason a refused chain is logged with (srvrun, certreload). */
#define CHAINPOL_REFUSAL                                                \
  "the leaf key is not the P-256 key of the private key, its keyUsage " \
  "lacks digitalSignature, or a signature other than SHA-256/384/512 "  \
  "or Ed25519"

/* RFC 9846 4.5.1.2: the policy an operator's own certificate chain
 * chain[0..n) (leaf first) must meet before the server serves it. The leaf's
 * key can sign with a scheme this server supports: a keyUsage it carries
 * asserts digitalSignature, and its key is P-256 (CertificateVerify is
 * ecdsa_secp256r1_sha256 only, so RSA, P-384, P-521, Ed25519 and X25519/X448
 * leaves are refused). Every certificate is signed with SHA-256, SHA-384 or
 * SHA-512 (ECDSA, RSA PKCS#1 or RSASSA-PSS) or with Ed25519; SHA-1,
 * SHA-224, Ed448 and unknown algorithms are refused. Trust anchor
 * exception: the LAST certificate, when its issuer equals its subject, is
 * not validated as part of the chain and may carry any algorithm; a
 * self-issued certificate elsewhere is checked like any other. n == 0 (no
 * external chain) is 1. Returns 1 when the chain meets the policy, else 0
 * (an unparseable certificate included). */
int chainpol_ok(const wired_span* chain, usz n);

/* RFC 9846 4.4.3: the server signs CertificateVerify with cert_seed (the
 * P-256 scalar), so the leaf chain[0] must carry cert_seed's public key.
 * Returns 1 when it does or n == 0 (no external chain: the self-signed
 * certificate is built from cert_seed), 0 when cert_seed is 0, the leaf is
 * not a P-256 key, or its key is another one. */
int chainpol_key_ok(const wired_span* chain, usz n, const u8* cert_seed);

#endif
