#include "crypto/pki/cert/chainpol/chainpol.h"

#include "castore_ku_golden.h"
#include "castore_path_golden.h"
#include "common/bytes/util/bytes.h"
#include "crypto/pki/encoding/x509/sigalgoid.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/pki/trust/castore/pathvalidate.h"
#include "ed25519chain_golden.h"
#include "p384chain_golden.h"
#include "p521chain_golden.h"
#include "psschain_golden.h"
#include "realchain_golden.h"
#include "rsachain_golden.h"
#include "spkialg_golden.h"
#include "test.h"

#define CPT_SPAN(der) wired_span_of(der, sizeof(der))
/* The P-256 leaf every non-leaf position below hangs from. */
#define CPT_LEAF CPT_SPAN(realchain_leaf_der)

/* Copy src and set the bytes at at[0] and at[1] (the last OID byte of the
 * tbsCertificate's and of the outer signatureAlgorithm) to v, after checking
 * both hold the same original value. */
static void cpt_patch(u8* dst, const u8* src, usz n, const usz at[2], u8 v) {
  bytes_memcpy(dst, src, n);
  CHECK(dst[at[0]] == dst[at[1]]);
  dst[at[0]] = v;
  dst[at[1]] = v;
}

/* Offsets of the 0x0b ending 2a 86 48 86 f7 0d 01 01 0b
 * (sha256WithRSAEncryption) in each fixture, re-derived from the bytes:
 * the OID body starts at 20/323 in rleaf256 and at 39/519 in rroot. */
static const usz cpt_leaf_at[2] = {28, 331};
static const usz cpt_root_at[2] = {47, 527};
/* 2a 86 48 ce 3d 04 03 02 (ecdsa-with-SHA256) body at 20/298 in int. */
static const usz cpt_int_at[2] = {27, 305};

static void test_chainpol_accepts_real_chains(void) {
  wired_span three[3] = {
      CPT_SPAN(realchain_leaf_der), CPT_SPAN(realchain_int_der),
      CPT_SPAN(realchain_root_der)};
  wired_span rsa[3] = {
      CPT_LEAF, CPT_SPAN(rsachain_rleaf256_der), CPT_SPAN(rsachain_rroot_der)};
  CHECK(rsachain_rleaf256_der[cpt_leaf_at[0]] == 0x0b);
  CHECK(rsachain_rroot_der[cpt_root_at[1]] == 0x0b);
  CHECK(chainpol_ok(three, 3) == 1);
  CHECK(chainpol_ok(rsa, 3) == 1);
  CHECK(chainpol_ok(three, 1) == 1);
  CHECK(chainpol_ok(three, 0) == 1);
}

/* sha1WithRSAEncryption (01 01 05) and an unknown OID are both refused. */
static void test_chainpol_refuses_sha1(void) {
  u8         leaf[sizeof(rsachain_rleaf256_der)];
  wired_span two[2] = {CPT_LEAF, CPT_SPAN(leaf)};
  cpt_patch(leaf, rsachain_rleaf256_der, sizeof leaf, cpt_leaf_at, 0x05);
  CHECK(chainpol_ok(two, 2) == 0);
  cpt_patch(leaf, rsachain_rleaf256_der, sizeof leaf, cpt_leaf_at, 0x7f);
  CHECK(chainpol_ok(two, 2) == 0);
}

/* ecdsa-with-SHA224 (04 03 01) is a known algorithm but not allowed. */
static void test_chainpol_refuses_sha224(void) {
  u8          in[sizeof(realchain_int_der)];
  wired_span  chain[2] = {CPT_SPAN(realchain_leaf_der), CPT_SPAN(in)};
  x509        c;
  x509_sigalg a;
  CHECK(x509_parse(CPT_SPAN(realchain_int_der), &c) == 1);
  CHECK(x509_sigalg_lookup(c.sig_alg_oid, c.sig_alg_params, &a) == 1);
  CHECK(a.key_kind == X509_SIG_ECDSA && a.hash_kind == X509_HASH_SHA256);
  CHECK(castore_cert_self_issued(CPT_SPAN(realchain_int_der)) == 0);
  cpt_patch(in, realchain_int_der, sizeof in, cpt_int_at, 0x01);
  CHECK(x509_parse(CPT_SPAN(in), &c) == 1);
  CHECK(x509_sigalg_lookup(c.sig_alg_oid, c.sig_alg_params, &a) == 1);
  CHECK(a.hash_kind == X509_HASH_SHA224);
  CHECK(chainpol_ok(chain, 2) == 0);
}

/* RFC 9846 4.5.1.2: only the last, self-issued certificate is exempt. */
static void test_chainpol_anchor_exception(void) {
  u8         root1[sizeof(rsachain_rroot_der)];
  u8         leaf1[sizeof(rsachain_rleaf256_der)];
  wired_span tail[3] = {
      CPT_LEAF, CPT_SPAN(rsachain_rroot_der), CPT_SPAN(root1)};
  wired_span mid[3] = {CPT_LEAF, CPT_SPAN(root1), CPT_SPAN(rsachain_rroot_der)};
  wired_span notself[3] = {
      CPT_LEAF, CPT_SPAN(rsachain_rroot_der), CPT_SPAN(leaf1)};
  cpt_patch(root1, rsachain_rroot_der, sizeof root1, cpt_root_at, 0x05);
  cpt_patch(leaf1, rsachain_rleaf256_der, sizeof leaf1, cpt_leaf_at, 0x05);
  CHECK(castore_cert_self_issued(CPT_SPAN(root1)) == 1);
  CHECK(chainpol_ok(tail, 3) == 1);
  CHECK(chainpol_ok(mid, 3) == 0);
  CHECK(chainpol_ok(notself, 3) == 0);
}

/* RFC 9846 4.5.1.2: a leaf keyUsage without digitalSignature, or junk. */
static void test_chainpol_refuses_leaf_ku(void) {
  static const u8 junk[16] = {0x30, 0x0e};
  wired_span      ka[1]    = {CPT_SPAN(pkp_kuka_der)};
  wired_span      j1[1]    = {CPT_SPAN(junk)};
  wired_span      j2[2]    = {CPT_SPAN(realchain_leaf_der), CPT_SPAN(junk)};
  CHECK(chainpol_ok(ka, 1) == 0);
  CHECK(chainpol_ok(j1, 1) == 0);
  CHECK(chainpol_ok(j2, 2) == 0);
  /* realchain_leaf_der carries no keyUsage extension: unrestricted */
  CHECK(castore_leaf_ku_signs(CPT_SPAN(realchain_leaf_der)) == 1);
  CHECK(chainpol_ok(j2, 1) == 1);
}

/* chainpol_ok of [P-256 leaf, cert]: pins cert's signatureAlgorithm. */
static int cpt_second_ok(wired_span cert) {
  wired_span two[2] = {CPT_LEAF, cert};
  return chainpol_ok(two, 2);
}

/* Each allowlist entry, pinned by a non-self-issued certificate in the
 * second position (so neither the anchor exception nor the P-256 leaf rule
 * can hide it): SHA-384, SHA-512, RSASSA-PSS over SHA-256/384/512 and
 * Ed25519. */
static void test_chainpol_accepts_each_algorithm(void) {
  CHECK(castore_cert_self_issued(CPT_SPAN(p384chain_leaf384_der)) == 0);
  CHECK(castore_cert_self_issued(CPT_SPAN(p521chain_leaf521_der)) == 0);
  CHECK(castore_cert_self_issued(CPT_SPAN(edchain_leaf_der)) == 0);
  CHECK(cpt_second_ok(CPT_SPAN(p384chain_leaf384_der)) == 1);
  CHECK(cpt_second_ok(CPT_SPAN(p521chain_leaf521_der)) == 1);
  CHECK(cpt_second_ok(CPT_SPAN(psschain_s256_der)) == 1);
  CHECK(cpt_second_ok(CPT_SPAN(psschain_s384_der)) == 1);
  CHECK(cpt_second_ok(CPT_SPAN(psschain_s512_der)) == 1);
  CHECK(cpt_second_ok(CPT_SPAN(edchain_leaf_der)) == 1);
}

/* id-Ed448 (1.3.101.113): edchain_leaf_der's signatureAlgorithm OID
 * 06 03 2b 65 70 sits at 37 (TBS) and 291 (outer); 136 is the SPKI. */
static void test_chainpol_refuses_ed448(void) {
  static const usz at[2] = {41, 295};
  u8               leaf[sizeof(edchain_leaf_der)];
  CHECK(edchain_leaf_der[at[0]] == 0x70 && edchain_leaf_der[140] == 0x70);
  cpt_patch(leaf, edchain_leaf_der, sizeof leaf, at, 0x71);
  CHECK(cpt_second_ok(CPT_SPAN(leaf)) == 0);
}

/* chainpol_ok of the single certificate cert. */
static int cpt_one_ok(wired_span cert) { return chainpol_ok(&cert, 1); }

/* RFC 9846 4.5.1.2: an X25519 leaf key can never sign CertificateVerify,
 * even with a keyUsage castore_leaf_ku_signs lets through, or as a
 * self-issued single certificate. */
static void test_chainpol_refuses_agreement_leaf(void) {
  wired_span ku[2] = {
      CPT_SPAN(castore_ku_x25519_leaf_ok_der), CPT_SPAN(castore_ku_root_der)};
  CHECK(castore_leaf_ku_signs(ku[0]) == 1);
  CHECK(chainpol_ok(ku, 2) == 0);
  CHECK(cpt_one_ok(CPT_SPAN(spkialg_x25519)) == 0);
}

/* RFC 8410 3: spkialg_x25519 with its SPKI OID 2b 65 6e (at 102) turned
 * into id-X448 (2b 65 6f); only the OID is under test. */
static void test_chainpol_refuses_x448_leaf(void) {
  u8 c[sizeof spkialg_x25519];
  bytes_memcpy(c, spkialg_x25519, sizeof c);
  CHECK(c[101] == 0x06 && c[105] == 0x6e);
  c[105] = 0x6f;
  CHECK(cpt_one_ok(CPT_SPAN(c)) == 0);
}

/* RFC 9846 4.5.1.2: the leaf key must suit a scheme THIS server signs
 * with -- ecdsa_secp256r1_sha256 only -- so RSA, P-384 and Ed25519 leaves
 * are refused (each fixture's own signature is ecdsa-with-SHA256). */
static void test_chainpol_refuses_non_p256_leaf(void) {
  CHECK(cpt_one_ok(CPT_SPAN(spkialg_p256_ok)) == 1);
  CHECK(cpt_one_ok(CPT_SPAN(spkialg_rsa)) == 0);
  CHECK(cpt_one_ok(CPT_SPAN(spkialg_p384_sha384)) == 0);
  CHECK(cpt_one_ok(CPT_SPAN(spkialg_ed25519)) == 0);
  CHECK(cpt_one_ok(CPT_SPAN(p384chain_leaf384_der)) == 0);
  CHECK(cpt_one_ok(CPT_SPAN(edchain_leaf_der)) == 0);
}

/* The leaf's public key is cert_seed's: the right scalar passes; another
 * scalar, no scalar, or a non-P-256 leaf fails; no chain passes. */
static void test_chainpol_key_matches_seed(void) {
  wired_span leaf[1] = {CPT_LEAF};
  wired_span rsa[1]  = {CPT_SPAN(spkialg_rsa)};
  u8         other[32];
  bytes_memcpy(other, realchain_leaf_priv, sizeof other);
  other[31] ^= 1;
  CHECK(chainpol_key_ok(leaf, 1, realchain_leaf_priv) == 1);
  CHECK(chainpol_key_ok(leaf, 1, other) == 0);
  CHECK(chainpol_key_ok(leaf, 1, 0) == 0);
  CHECK(chainpol_key_ok(rsa, 1, realchain_leaf_priv) == 0);
  CHECK(chainpol_key_ok(leaf, 0, 0) == 1);
}

void test_chainpol(void) {
  test_chainpol_accepts_each_algorithm();
  test_chainpol_refuses_ed448();
  test_chainpol_refuses_agreement_leaf();
  test_chainpol_refuses_x448_leaf();
  test_chainpol_refuses_non_p256_leaf();
  test_chainpol_key_matches_seed();
  test_chainpol_accepts_real_chains();
  test_chainpol_refuses_sha1();
  test_chainpol_refuses_sha224();
  test_chainpol_anchor_exception();
  test_chainpol_refuses_leaf_ku();
}
