#include "common/bytes/util/bytes.h"
#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.h"
#include "crypto/pki/cert/certreq/certreq.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/sflight/certmsg.h"

/* The messages of the DTLS 1.3 server's flight (RFC 9147 5.7). */

/* RFC 9147 5.4: legacy_version 0xfefd, an empty session id echo, the real
 * version in supported_versions. */
void dtls13_server_hello(dtls* d, const u8 random[32], const u8 pub[32]) {
  static const u8 a[6]  = {2, 0, 0, 86, 0xfe, 0xfd};
  static const u8 b[20] = {0,    0x13, 0x01, 0,  0, 46, 0, 43, 0, 2,
                           0xfe, 0xfc, 0,    51, 0, 36, 0, 29, 0, 32};
  wired_obuf      o     = dtlsfl_room(&d->out);
  dtls_put(&o, a, sizeof a);
  dtls_put(&o, random, 32);
  dtls_put(&o, b, sizeof b);
  dtls_put(&o, pub, 32);
  dtls_emit(d, o.len, 0);
}

static void dtls13_extensions(dtls* d, const dtls_ch* ch) {
  static const u8 head[6] = {HS_ENCRYPTED_EXT, 0, 0, 0, 0, 0};
  wired_obuf      o       = dtlsfl_room(&d->out);
  dtls_put(&o, head, sizeof head);
  dtls_put_media(&o, ch);
  o.p[3] = (u8)(o.len - 4);
  o.p[5] = (u8)(o.len - 6);
  dtls_emit(d, o.len, 2);
}

static void dtls13_cert_request(dtls* d) {
  static const u8 alg[2] = {4, 3}; /* ecdsa_secp256r1_sha256 */
  wired_obuf      o      = dtlsfl_room(&d->out);
  certreq_build(wired_span_of(alg, 2), &o);
  dtls_emit(d, o.len, 2);
}

static void dtls13_certificate(dtls* d) {
  wired_obuf           o  = dtlsfl_room(&d->out);
  sflight_certchain_in in = {&d->cfg.cert, 1};
  sflight_certificate_chain(&in, &o);
  dtls_emit(d, o.len, 2);
}

static int dtls13_cert_verify(dtls* d) {
  wired_obuf o = dtlsfl_room(&d->out);
  u8         h[32];
  dtls_th_hash(d, h);
  if (!cvecdsa_build(d->cfg.priv, wired_span_of(h, 32), o.p, o.cap, &o.len)) {
    return 0;
  }
  dtls_emit(d, o.len, 2);
  return 1;
}

static void dtls13_server_finished(dtls* d, const u8 secret[32]) {
  static const u8 head[4] = {HS_FINISHED, 0, 0, 32};
  wired_obuf      o       = dtlsfl_room(&d->out);
  u8              h[32], v[32];
  dtls_th_hash(d, h);
  dtlskdf_finished13(secret, h, v);
  dtls_put(&o, head, sizeof head);
  dtls_put(&o, v, 32);
  dtls_emit(d, o.len, 2);
}

/* EncryptedExtensions .. Finished. */
int dtls13_protected(dtls* d, const dtls_ch* ch, const u8 server[32]) {
  dtls13_extensions(d, ch);
  dtls13_cert_request(d);
  dtls13_certificate(d);
  if (!dtls13_cert_verify(d)) {
    return DTLS_A_INTERNAL;
  }
  dtls13_server_finished(d, server);
  return 0;
}
