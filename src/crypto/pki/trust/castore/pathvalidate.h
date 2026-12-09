#ifndef CASTORE_PATHVALIDATE_H
#define CASTORE_PATHVALIDATE_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "crypto/pki/trust/castore/castore.h"

/** Longest path castore_validate_chain examines, in certificates (leaf and
 * trust-anchor-issued tail included). Name-constraint checking costs
 * O(n_certs^2 x subtree entries) and policy folding O(n_certs), so without
 * a bound the peer that sent the chain chooses the verifier's work
 * (CVE-2018-16875 / CVE-2024-34702 class). 10 equals TLS_CERT_CHAIN_MAX
 * (tls/handshake/core/tls/cert.h), the only producer of a path in this
 * SDK, so no chain the handshake can deliver is cut off; a longer path
 * fails closed (rejected before any per-certificate work). */
#define CASTORE_PATH_MAX_CERTS 10

/* RFC 5280 6.1. Validate a certificate path certs[0..n_certs) ordered leaf
 * first. certs[0] (the leaf, a server certificate) must permit
 * id-kp-serverAuth per its extKeyUsage (RFC 5280 4.2.1.12; absent extension
 * is unrestricted). For each adjacent pair certs[i]/certs[i+1] the issuer
 * Name of certs[i] must equal the subject Name of certs[i+1], certs[i+1]
 * must be a CA permitted to sign certificates (basicConstraints cA TRUE and,
 * if keyUsage is present, keyCertSign set), and certs[i]'s signature must
 * verify under certs[i+1]'s key. The tail certs[n_certs-1] must chain to a
 * trust anchor in s: a registered root whose subject equals the tail's issuer
 * (and which signs the tail). When now (decimal YYYYMMDDHHMMSS, the
 * x509_validity_ok convention) is non-zero, every certificate's validity
 * period and the matched anchor's must include it (RFC 5280 6.1.3 (a)(2));
 * 0 skips the time check. Returns 1 if the whole path validates, else 0. */
int castore_validate_chain(
    const castore* s, const wired_span* certs, usz n_certs, u64 now);

/* RFC 5280 6.1 / 7.1: 1 if a registered root's subject names cert's
 * issuer (caseIgnoreMatch, as castore_validate_chain compares), so a path
 * ending at cert can reach an anchor at all. A name match only: no
 * signature is checked. */
int castore_names_issuer(const castore* s, wired_span cert);

/* RFC 5280 6.1: 1 if cert's subject and issuer Names are identical by the
 * 7.1 rules (caseIgnoreMatch), the same as name chaining. Malformed Name
 * fields are not self-issued. */
int castore_cert_self_issued(wired_span cert);

/* RFC 5280 4.2.1.12: 1 if the leaf's key may sign a TLS CertificateVerify:
 * a keyUsage it carries asserts digitalSignature. An id-X25519/X448 key
 * passes here (its keyAgreement rule is checked elsewhere); 0 when the
 * certificate does not parse. */
int castore_leaf_ku_signs(wired_span leaf);

/* castore_validate_chain with the leaf's required extKeyUsage purpose given
 * (RFC 5280 4.2.1.12): x509_oid_client_auth to validate a TLS client's
 * chain. purpose is an OID body view, e.g. of x509_oid_server_auth. */
int castore_validate_chain_for(
    const castore*    s,
    const wired_span* certs,
    usz               n_certs,
    u64               now,
    wired_span        purpose);

#endif
