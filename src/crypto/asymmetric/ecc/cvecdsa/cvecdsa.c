#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.h"

#include "common/bytes/span/span.h"
#include "common/bytes/util/be.h"
#include "crypto/asymmetric/ecc/cvecdsa/signed.h"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.h"
#include "crypto/asymmetric/ecc/p256sign/sign.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/handshake.h"

/* Sign the signed content and DER-encode (r, s). Returns 0 when priv is
 * refused (FIPS 186-5 6.4.1); the at most 72-octet ECDSA-Sig-Value always
 * fits der[72]. */
static int cvec_sign(
    const u8 priv[32], wired_span transcript_hash, u8* der, usz* der_len) {
  u8  content[CVECDSA_CONTENT_MAX], h[32], r[32], s[32];
  usz n = cvecdsa_signed_content(transcript_hash, content);
  wired_sha256(content, n, h);
  if (!p256sign_sign(priv, h, r, s)) {
    return 0;
  }
  ecdsasig_encode(r, s, der, 72, der_len);
  return 1;
}

/* Emit header(4) + scheme(2) + sig_len(2) + DER signature. */
static void cvec_emit(u8* out, wired_span der, usz* out_len) {
  usz off = hs_begin(out, der.n + 8, HS_CERTIFICATE_VERIFY);
  be_put_be16(out + off, SIG_ECDSA_SECP256R1_SHA256);
  be_put_be16(out + off + 2, (u16)der.n);
  for (usz i = 0; i < der.n; i++) {
    out[off + 4 + i] = der.p[i];
  }
  *out_len = off + 4 + der.n;
  hs_finish(out, *out_len);
}

int cvecdsa_build(
    const u8   priv[32],
    wired_span transcript_hash,
    u8*        out,
    usz        cap,
    usz*       out_len) {
  u8  der[72];
  usz der_len = 0;
  if (!cvec_sign(priv, transcript_hash, der, &der_len)) {
    return 0;
  }
  if (cap < der_len + 8) {
    return 0;
  }
  cvec_emit(out, (wired_span){der, der_len}, out_len);
  return 1;
}
