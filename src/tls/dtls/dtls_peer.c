#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/platform/rng/rng.h"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.h"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.h"
#include "crypto/pki/encoding/x509/ec_pubkey.h"
#include "crypto/pki/encoding/x509/spki.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/x25519.h"

/* The client's identity: RFC 8122 6.2 (the certificate is the one the SDP
 * named) and the proof that it holds the key. */

/* RFC 8122 5: the hash of the whole DER certificate. */
static int dtls_fp_ok(const dtls* d, wired_span der) {
  u8 fp[32];
  wired_sha256(der.p, der.n, fp);
  return ct_diff32(fp, d->cfg.peer_fp) == 0;
}

static int dtls_spki(wired_span der, x509* c, wired_span* oid, wired_span* k) {
  return x509_parse(der, c) && x509_public_key(c->tbs, oid, k);
}

static int dtls_peer_key(wired_span der, u8 key[64]) {
  x509       c;
  wired_span oid, bits;
  return dtls_spki(der, &c, &oid, &bits) && x509_spki_p256(c.tbs, oid) &&
         x509_ec_pubkey(bits, key, key + 32);
}

/* RFC 8122 6.2 asks for bad_certificate also when there is none. */
int dtls_peer_cert(dtls* d, wired_span der) {
  if (der.n == 0 || !dtls_fp_ok(d, der)) {
    return DTLS_A_BAD_CERT;
  }
  return dtls_need(dtls_peer_key(der, d->peer_key), DTLS_A_UNSUP_CERT);
}

static int dtls_sig_ok(const u8 key[64], wired_span sig, const u8 hash[32]) {
  u8 r[32], s[32];
  return ecdsasig_decode(sig, r, s, 32) &&
         ecdsa_p256_verify(key, key + 32, r, s, hash);
}

/* tls_certverify_parse, and nothing after the signature. */
static int dtls_cv_parse(wired_span body, u16* scheme, wired_span* sig) {
  return tls_certverify_parse(body, scheme, sig) && body.n == 4 + sig->n;
}

int dtls_peer_verify(const dtls* d, wired_span body, const u8 hash[32]) {
  u16        scheme;
  wired_span sig;
  if (!dtls_cv_parse(body, &scheme, &sig)) {
    return DTLS_A_DECODE;
  }
  if (scheme != SIG_ECDSA_SECP256R1_SHA256) {
    return DTLS_A_ILLEGAL; /* not in our CertificateRequest */
  }
  return dtls_need(dtls_sig_ok(d->peer_key, sig, hash), DTLS_A_DECRYPT);
}

int dtls_eph(u8 priv[32], u8 pub[32]) {
  return rng_bytes(priv, 32) && wired_x25519_base(pub, priv);
}

/* RFC 5764 4.2: 2 * (key + salt). */
usz dtls_srtp_len(u16 profile) {
  return profile == DTLS_SRTP_GCM128 ? 2 * (16 + 12) : 2 * (16 + 14);
}

/* client key | server key | client salt | server salt */
void dtls_srtp_split(dtls_srtp* s, const u8* km) {
  usz n = dtls_srtp_len(s->profile) / 2 - 16;
  bytes_memcpy(s->client_key, km, 16);
  bytes_memcpy(s->server_key, km + 16, 16);
  bytes_memcpy(s->client_salt, km + 32, n);
  bytes_memcpy(s->server_salt, km + 32 + n, n);
}
