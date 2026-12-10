#include "tls/handshake/core/tls/certverify.h"

#include "crypto/asymmetric/ecc/ecdsasig/sig_value.h"
#include "crypto/asymmetric/ecc/ed25519/ed25519.h"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.h"
#include "crypto/asymmetric/ecc/p384/ecdsa_verify.h"
#include "crypto/asymmetric/rsa/rsa_pss_verify.h"
#include "crypto/asymmetric/rsa/rsa_verify.h"
#include "crypto/pki/encoding/x509/ec_pubkey.h"
#include "crypto/pki/encoding/x509/rsa_pubkey.h"
#include "crypto/pki/encoding/x509/spki.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "crypto/symmetric/hash/hash/sha384.h"

/* RFC 9846 4.5.2. The signed content: 64*0x20, the context string, a 0x00
 * separator, then the transcript hash (Hash.length: 32 or 48). Indexed by
 * the client flag; both strings are 33 octets. */
static const char* const cv_ctx_str[2] = {
    "TLS 1.3, server CertificateVerify", "TLS 1.3, client CertificateVerify"};

/* 98 + the longest transcript hash (SHA-384). */
#define CV_CONTENT_MAX (98 + 48)

static void fill_pad(u8 out[64]) {
  for (usz i = 0; i < 64; i++) {
    out[i] = 0x20;
  }
}

static void put_ctx(u8* out, int client) {
  for (usz i = 0; i < 33; i++) {
    out[i] = (u8)cv_ctx_str[client][i];
  }
}

static void put_hash(u8* out, const u8* transcript_hash, usz n) {
  for (usz i = 0; i < n; i++) {
    out[i] = transcript_hash[i];
  }
}

static usz cv_build_signed(
    const u8* transcript_hash, usz hash_len, int client, u8* out) {
  fill_pad(out);
  put_ctx(out + 64, client);
  out[97] = 0x00;
  put_hash(out + 98, transcript_hash, hash_len);
  return 98 + hash_len;
}

/* Accepts the SPKI (tbs for its parameters, algorithm OID) for a scheme. */
typedef int (*certverify_alg_fn)(wired_span tbs, wired_span alg_oid);

/* RFC 5480 2.1.1: ecdsa_secp256r1_sha256 needs id-ecPublicKey (not the
 * restricted id-ecDH / id-ecMQV) with the secp256r1 namedCurve; absent,
 * implicitCurve and specifiedCurve parameters fail x509_ec_curve. */
static int cv_alg_p256(wired_span tbs, wired_span alg_oid) {
  wired_span curve;
  return x509_is_ec(alg_oid) && x509_ec_curve(tbs, &curve) &&
         x509_is_p256(curve);
}

/* RFC 9846 4.3.3: ecdsa_secp384r1_sha384 needs a secp384r1 key (RFC 5480
 * 2.1.1, as for P-256). */
static int cv_alg_p384(wired_span tbs, wired_span alg_oid) {
  wired_span curve;
  return x509_is_ec(alg_oid) && x509_ec_curve(tbs, &curve) &&
         x509_is_p384(curve);
}

/* RFC 9846 4.3.3: rsa_pss_rsae_* needs an rsaEncryption key. */
static int cv_alg_rsa(wired_span tbs, wired_span alg_oid) {
  (void)tbs;
  return x509_is_rsa(alg_oid);
}

/* RFC 8410 3/6: only an id-Ed25519 key is an Ed25519 verification key. */
static int cv_alg_ed25519(wired_span tbs, wired_span alg_oid) {
  (void)tbs;
  return x509_is_ed25519(alg_oid);
}

/* View the end-entity certificate's subjectPublicKey BIT STRING value,
 * provided its SPKI algorithm is one alg_ok accepts. */
static int cert_spki_key(
    wired_span cert, certverify_alg_fn alg_ok, wired_span* key) {
  x509       c;
  wired_span oid;
  if (!x509_parse(cert, &c)) {
    return 0;
  }
  if (!x509_public_key(c.tbs, &oid, key)) {
    return 0;
  }
  return alg_ok(c.tbs, oid);
}

/* An ECDSA public key + (r, s) signature, all fixed 32-byte fields. */
typedef struct {
  u8 x[32], y[32], r[32], s[32];
} certverify_ecdsa_fields;

/* Pull the EC point and the (r, s) signature. */
static int ecdsa_inputs(
    wired_span cert, wired_span sig, certverify_ecdsa_fields* f) {
  wired_span key;
  if (!cert_spki_key(cert, cv_alg_p256, &key)) {
    return 0;
  }
  if (!x509_ec_pubkey(key, f->x, f->y)) {
    return 0;
  }
  return ecdsasig_decode(sig, f->r, f->s, 32);
}

static int verify_ecdsa(wired_span cert, wired_span sig, const u8 hash[32]) {
  certverify_ecdsa_fields f;
  if (!ecdsa_inputs(cert, sig, &f)) {
    return 0;
  }
  return ecdsa_p256_verify(f.x, f.y, f.r, f.s, hash);
}

static int verify_rsa(wired_span cert, wired_span sig, const u8 hash[32]) {
  wired_span key, n, e;
  if (!cert_spki_key(cert, cv_alg_rsa, &key)) {
    return 0;
  }
  if (!x509_rsa_pubkey(key, &n, &e)) {
    return 0;
  }
  /* RFC 9846 9.1: rsa_pss_rsae_sha256 is RSASSA-PSS (never PKCS#1 v1.5). */
  rsa_pub pub = {n, e};
  return rsa_pss_verify(&pub, sig, wired_span_of(hash, 32));
}

/* RFC 5280 4.1.2.7: a 32-byte raw key wrapped in the BIT STRING's leading
 * unused-bits octet (0x00). */
static int is_ed25519_bits(wired_span bits) {
  return bits.n == ED25519_PUBKEY + 1 && bits.p[0] == 0x00;
}

/* The 32-byte Ed25519 public key from the certificate, past the unused-bits
 * octet. */
static int ed25519_key(wired_span cert, const u8** key) {
  wired_span bits;
  if (!cert_spki_key(cert, cv_alg_ed25519, &bits)) {
    return 0;
  }
  if (!is_ed25519_bits(bits)) {
    return 0;
  }
  *key = bits.p + 1;
  return 1;
}

static int verify_ed25519(wired_span cert, wired_span sig, wired_span content) {
  const u8* key;
  if (sig.n != ED25519_SIG) {
    return 0;
  }
  if (!ed25519_key(cert, &key)) {
    return 0;
  }
  return ed25519_verify(sig.p, content.p, content.n, key);
}

/* RFC 9846 4.3.3: ecdsa_secp384r1_sha384 over SHA-384 of the content. */
/* A P-384 public key + (r, s) signature, all fixed 48-byte fields. */
typedef struct {
  u8 x[48], y[48], r[48], s[48];
} certverify_p384_fields;

static int p384_inputs(
    wired_span cert, wired_span sig, certverify_p384_fields* f) {
  wired_span key;
  if (!cert_spki_key(cert, cv_alg_p384, &key)) {
    return 0;
  }
  return x509_ec_pubkey384(key, f->x, f->y) &&
         ecdsasig_decode(sig, f->r, f->s, 48);
}

static int verify_p384(wired_span cert, wired_span sig, wired_span content) {
  certverify_p384_fields f;
  u8                     h[48];
  if (!p384_inputs(cert, sig, &f)) {
    return 0;
  }
  sha384(content.p, content.n, h);
  return ecdsa_p384_verify(f.x, f.y, f.r, f.s, h);
}

static int verify_p256(wired_span cert, wired_span sig, wired_span content) {
  u8 hash[32];
  wired_sha256(content.p, content.n, hash);
  return verify_ecdsa(cert, sig, hash);
}

static int verify_pss(wired_span cert, wired_span sig, wired_span content) {
  u8 hash[32];
  wired_sha256(content.p, content.n, hash);
  return verify_rsa(cert, sig, hash);
}

/* RFC 9846 4.5.2: each SignatureScheme this SDK verifies. */
static const struct {
  u16 scheme;
  int (*verify)(wired_span cert, wired_span sig, wired_span content);
} cv_schemes[] = {
    {TLS_SCHEME_ECDSA_P256, verify_p256},
    {TLS_SCHEME_ECDSA_P384, verify_p384},
    {TLS_SCHEME_RSA_PSS_SHA256, verify_pss},
    {TLS_SCHEME_ED25519, verify_ed25519},
};

static int verify_scheme(const certverify_in* in, wired_span content) {
  for (usz i = 0; i < sizeof(cv_schemes) / sizeof(cv_schemes[0]); i++) {
    if (cv_schemes[i].scheme == in->scheme) {
      return cv_schemes[i].verify(in->cert, in->sig, content);
    }
  }
  return 0;
}

int tls_verify_cert_signature(const certverify_in* in) {
  return tls_verify_cert_signature_ctx(in, 0, 32);
}

int tls_verify_cert_signature_ctx(
    const certverify_in* in, int client, usz hash_len) {
  u8         buf[CV_CONTENT_MAX];
  wired_span content;
  if (hash_len > CV_CONTENT_MAX - 98) {
    return 0;
  }
  content = wired_span_of(
      buf, cv_build_signed(in->transcript_hash, hash_len, client != 0, buf));
  return verify_scheme(in, content);
}
