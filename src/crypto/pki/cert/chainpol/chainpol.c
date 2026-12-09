#include "crypto/pki/cert/chainpol/chainpol.h"

#include "crypto/pki/encoding/x509/sigalgoid.h"
#include "crypto/pki/encoding/x509/spki.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/pki/trust/castore/pathvalidate.h"

/* RFC 9846 4.5.1.2: the digests a served chain may be signed with;
 * X509_HASH_NONE is Ed25519 (PureEdDSA). SHA-224 is not listed. */
static const u8 chainpol_hashes[] = {
    X509_HASH_SHA256, X509_HASH_SHA384, X509_HASH_SHA512, X509_HASH_NONE};

static int chainpol_hash_ok(u8 hash_kind) {
  for (usz i = 0; i < sizeof chainpol_hashes; i++) {
    if (chainpol_hashes[i] == hash_kind) {
      return 1;
    }
  }
  return 0;
}

/* cert's signatureAlgorithm, 0 when it does not parse or is unknown. */
static int chainpol_sigalg(wired_span cert, x509_sigalg* a) {
  x509 c;
  return x509_parse(cert, &c) &&
         x509_sigalg_lookup(c.sig_alg_oid, c.sig_alg_params, a);
}

static int chainpol_cert_ok(wired_span cert) {
  x509_sigalg a;
  return chainpol_sigalg(cert, &a) && chainpol_hash_ok(a.hash_kind);
}

/* RFC 9846 4.5.1.2: a self-signed trust anchor is not validated as part of
 * the chain, so the last certificate, when self-issued, may use any
 * algorithm. */
static int chainpol_tail_ok(wired_span cert) {
  return castore_cert_self_issued(cert) || chainpol_cert_ok(cert);
}

static int chainpol_body_ok(const wired_span* chain, usz n) {
  for (usz i = 0; i < n; i++) {
    if (!chainpol_cert_ok(chain[i])) {
      return 0;
    }
  }
  return 1;
}

/* RFC 8410 3: an X25519/X448 key agrees, it never signs. */
static int chainpol_agreement_key(wired_span oid) {
  return x509_is_x25519(oid) || x509_is_x448(oid);
}

/* RFC 9846 4.5.1.2: the leaf's key is compatible with some signature
 * scheme; 0 when the certificate does not parse. */
static int chainpol_key_signs(wired_span cert) {
  x509       c;
  wired_span oid, key;
  return x509_parse(cert, &c) && x509_public_key(c.tbs, &oid, &key) &&
         !chainpol_agreement_key(oid);
}

/* RFC 9846 4.5.1.2: the leaf's key must be allowed to sign. */
static int chainpol_head_ok(const wired_span* chain, usz n) {
  return castore_leaf_ku_signs(chain[0]) && chainpol_key_signs(chain[0]) &&
         chainpol_body_ok(chain, n - 1);
}

int chainpol_ok(const wired_span* chain, usz n) {
  if (n == 0) {
    return 1;
  }
  return chainpol_head_ok(chain, n) && chainpol_tail_ok(chain[n - 1]);
}
