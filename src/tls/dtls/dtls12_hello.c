#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.h"
#include "crypto/asymmetric/ecc/p256sign/sign.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"
#include "tls/handshake/core/tls/ext_algs.h"

/* DTLS 1.2 server, the first flight: ServerHello, Certificate,
 * ServerKeyExchange, CertificateRequest, ServerHelloDone, for
 * TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 with X25519 (RFC 5246 7.4, RFC
 * 8422 5). */

#define DTLS12_RENEG_SCSV 0x00ff

/* An answer only to what was offered (RFC 5246 7.4.1.4). */
static void dtls12_answer(
    wired_obuf* o, const dtls_ch* ch, u16 type, const u8* ext, usz n) {
  wired_span e;
  if (dtls_ch_ext(ch, type, &e)) {
    dtls_put(o, ext, n);
  }
}

static void dtls12_put_reneg(wired_obuf* o, const dtls_ch* ch) {
  static const u8 reneg[5] = {0xff, 0x01, 0, 1, 0};
  wired_span      e;
  if (dtls_ch_ext(ch, DTLS_EXT_RENEG, &e) ||
      dtls_list16(ch->suites, DTLS12_RENEG_SCSV)) {
    dtls_put(o, reneg, sizeof reneg);
  }
}

/* The extensions, in the order the message has them. */
static void dtls12_put_exts(wired_obuf* o, const dtls_ch* ch) {
  static const u8 ems[4]    = {0, DTLS_EXT_EMS, 0, 0};
  static const u8 points[6] = {0, DTLS_EXT_POINTS, 0, 2, 1, 0};
  dtls12_answer(o, ch, DTLS_EXT_EMS, ems, sizeof ems);
  dtls12_answer(o, ch, DTLS_EXT_POINTS, points, sizeof points);
  dtls12_put_reneg(o, ch);
  dtls_put_media(o, ch);
}

static void dtls12_server_hello(dtls* d, const dtls_ch* ch) {
  static const u8 a[6] = {2, 0, 0, 0, 0xfe, 0xfd};
  /* session_id empty, suite, null compression, extensions length */
  static const u8 b[6] = {0, 0xc0, 0x2b, 0, 0, 0};
  wired_obuf      o    = dtlsfl_room(&d->out);
  dtls_put(&o, a, sizeof a);
  dtls_put(&o, d->randoms + 32, 32);
  dtls_put(&o, b, sizeof b);
  dtls12_put_exts(&o, ch);
  o.p[3]  = (u8)(o.len - 4);
  o.p[43] = (u8)(o.len - 44);
  dtls_emit(d, o.len, 0);
}

static void dtls12_certificate(dtls* d) {
  wired_obuf o = dtlsfl_room(&d->out);
  u32        n = (u32)d->cfg.cert.n;
  dtls_put8(&o, 11);
  dtls_put24(&o, n + 6);
  dtls_put24(&o, n + 3);
  dtls_put24(&o, n);
  dtls_put(&o, d->cfg.cert.p, n);
  dtls_emit(d, o.len, 0);
}

/* RFC 8422 5.4: the signature covers both randoms and the parameters. */
static int dtls12_sign(const dtls* d, const u8* params, u8* der, usz* n) {
  sha256_ctx c;
  u8         h[32], r[32], s[32];
  sha256_init(&c);
  sha256_update(&c, d->randoms, 64);
  sha256_update(&c, params, 36);
  sha256_final(&c, h);
  return p256sign_sign(d->cfg.priv, h, r, s) &&
         ecdsasig_encode(r, s, der, 72, n);
}

static int dtls12_server_kex(dtls* d) {
  u8         params[36] = {3, 0, 29, 32}; /* named_curve x25519 */
  u8         der[72];
  usz        n = 0;
  wired_obuf o = dtlsfl_room(&d->out);
  if (!dtls_eph(d->eph, params + 4) || !dtls12_sign(d, params, der, &n)) {
    return 0;
  }
  dtls_put8(&o, 12);
  dtls_put24(&o, (u32)(sizeof params + 4 + n));
  dtls_put(&o, params, sizeof params);
  dtls_put16(&o, SIG_ECDSA_SECP256R1_SHA256);
  dtls_put16(&o, (u16)n);
  dtls_put(&o, der, n);
  dtls_emit(d, o.len, 0);
  return 1;
}

/* CertificateRequest: ecdsa_sign, ecdsa_secp256r1_sha256, no CA names;
 * then ServerHelloDone. */
static void dtls12_request_done(dtls* d) {
  static const u8 req[12] = {13, 0, 0, 8, 1, 64, 0, 2, 4, 3, 0, 0};
  static const u8 done[4] = {14, 0, 0, 0};
  wired_obuf      o       = dtlsfl_room(&d->out);
  dtls_put(&o, req, sizeof req);
  dtls_emit(d, o.len, 0);
  o = dtlsfl_room(&d->out);
  dtls_put(&o, done, sizeof done);
  dtls_emit(d, o.len, 0);
}

int dtls12_build(dtls* d, const dtls_ch* ch) {
  dtlsfl_begin(&d->out);
  dtls12_server_hello(d, ch);
  dtls12_certificate(d);
  if (!dtls12_server_kex(d)) {
    return 0;
  }
  dtls12_request_done(d);
  return 1;
}
