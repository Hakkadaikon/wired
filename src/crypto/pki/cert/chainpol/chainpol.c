#include "crypto/pki/cert/chainpol/chainpol.h"

#include "common/bytes/util/ct.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/pki/encoding/x509/ec_pubkey.h"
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

/* RFC 5480 2.1.1: an id-ecPublicKey SPKI on namedCurve prime256v1. */
static int chainpol_p256_spki(wired_span tbs, wired_span oid) {
  wired_span curve;
  return x509_is_ec(oid) && x509_ec_curve(tbs, &curve) && x509_is_p256(curve);
}

/* cert's P-256 public key into key; 0 when it does not parse or is not
 * P-256 (RSA, P-384, Ed25519, X25519/X448, ...). */
static int chainpol_p256_key(wired_span cert, wired_span* key) {
  x509       c;
  wired_span oid;
  return x509_parse(cert, &c) && x509_public_key(c.tbs, &oid, key) &&
         chainpol_p256_spki(c.tbs, oid);
}

/* RFC 9846 4.5.1.2: the leaf's key is "compatible with some supported
 * signature scheme" -- supported by THIS server, which signs
 * CertificateVerify only with ecdsa_secp256r1_sha256 (sdrv_flight_emit.c),
 * so the leaf key must be P-256. */
static int chainpol_key_signs(wired_span cert) {
  wired_span key;
  return chainpol_p256_key(cert, &key);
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

/* The leaf's P-256 point X || Y into xy. */
static int chainpol_leaf_xy(wired_span leaf, u8 xy[64]) {
  wired_span key;
  return chainpol_p256_key(leaf, &key) && x509_ec_pubkey(key, xy, xy + 32);
}

/* seed * G equals the leaf's public key (both public once derived). */
static int chainpol_seed_matches(wired_span leaf, const u8* seed) {
  u8 xy[64], pub[P256_PUBKEY_LEN];
  return chainpol_leaf_xy(leaf, xy) && p256_pubkey_encode(pub, seed) &&
         ct_diffn(pub + 1, xy, sizeof xy) == 0;
}

int chainpol_key_ok(const wired_span* chain, usz n, const u8* cert_seed) {
  return n == 0 || (cert_seed && chainpol_seed_matches(chain[0], cert_seed));
}
