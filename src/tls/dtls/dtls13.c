#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/platform/rng/rng.h"
#include "crypto/asymmetric/ecc/cvecdsa/signed.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/x25519.h"

/* DTLS 1.3 server handshake (RFC 9147 5.7, messages of RFC 9846 4):
 * TLS_AES_128_GCM_SHA256, X25519, ecdsa_secp256r1_sha256. A
 * HelloRetryRequest only for the cookie: every browser sends an X25519
 * share. */

/* RFC 9846 7.1 from the ECDHE secret to the handshake keys: fills hs (the
 * Handshake Secret) and server (the server's traffic secret). */
static void dtls13_hs_keys(
    dtls* d, const u8 ecdhe[32], u8 hs[32], u8 server[32]) {
  u8 zero[32] = {0}, early[32], h[32];
  dtls_th_hash(d, h);
  dtlskdf_next(0, zero, early);
  dtlskdf_next(early, ecdhe, hs);
  dtlskdf_derive(hs, "c hs traffic", h, d->secret);
  dtlskdf_derive(hs, "s hs traffic", h, server);
  dtlsrec_key13(d->rec.rx, d->secret, 2);
  dtlsrec_key13(d->rec.tx, server, 2);
}

/* The application secrets and the SRTP keys, over ClientHello..server
 * Finished. They are installed only with the client's Finished, so no
 * application data can be read before it. */
static void dtls13_app_secrets(dtls* d, const u8 hs[32]) {
  u8 zero[32] = {0}, master[32], exp[32], h[32], km[60];
  dtls_th_hash(d, h);
  dtlskdf_next(hs, zero, master);
  dtlskdf_derive(master, "c ap traffic", h, d->rx_secret);
  dtlskdf_derive(master, "s ap traffic", h, d->tx_secret);
  dtlskdf_derive(master, "exp master", h, exp);
  dtlskdf_export13(
      exp, "EXTRACTOR-dtls_srtp",
      wired_mspan_of(km, dtls_srtp_len(d->srtp.profile)));
  dtls_srtp_split(&d->srtp, km);
  bytes_wipe(master, sizeof master);
  bytes_wipe(exp, sizeof exp);
  bytes_wipe(km, sizeof km);
}

/* The server's values: random, X25519 key pair, ECDHE secret. */
typedef struct {
  u8 random[32], priv[32], pub[32], ecdhe[32];
} dtls13_eph;

static int dtls13_fresh(dtls13_eph* e) {
  return rng_bytes(e->random, 32) && dtls_eph(e->priv, e->pub);
}

static int dtls13_ecdhe(dtls13_eph* e, const u8 share[32]) {
  if (!dtls13_fresh(e)) {
    return DTLS_A_INTERNAL;
  }
  return dtls_need(wired_x25519(e->ecdhe, e->priv, share), DTLS_A_ILLEGAL);
}

static int dtls13_build(dtls* d, const dtls_ch* ch, const dtls13_eph* e) {
  u8  hs[32], server[32];
  int a;
  dtlsfl_begin(&d->out);
  dtls13_server_hello(d, e->random, e->pub);
  dtls13_hs_keys(d, e->ecdhe, hs, server);
  a = dtls13_protected(d, ch, server);
  dtls13_app_secrets(d, hs);
  bytes_wipe(hs, sizeof hs);
  bytes_wipe(server, sizeof server);
  return a;
}

/* The flight and the keys of epoch 2, or neither: without a ServerHello the
 * client reads only an alert in the clear. */
static int dtls13_answer(dtls_run* r, const dtls_ch* ch, const dtls13_eph* e) {
  dtls* d = r->d;
  int   a = dtls13_build(d, ch, e);
  if (a) {
    return a;
  }
  d->rx_epoch = d->tx_epoch = 2;
  dtls_flight(r);
  return 0;
}

static int dtls13_go(
    dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m, const u8* share) {
  dtls*      d = r->d;
  dtls13_eph e;
  int        a = dtls13_ecdhe(&e, share);
  if (a) {
    bytes_wipe(&e, sizeof e);
    return a;
  }
  d->rec.mode     = DTLSREC_MODE_13;
  d->srtp.profile = ch->profile;
  dtls_th_add(d, m->raw);
  a = dtls13_answer(r, ch, &e);
  bytes_wipe(&e, sizeof e);
  return a;
}

int dtls13_accept(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  u8  share[32];
  int a = dtls13_check(ch, share);
  a     = a ? a : dtls_cookie13(r, ch, m);
  return (a | r->refused) ? a : dtls13_go(r, ch, m, share);
}

/* RFC 9846 4.5.1: an empty context, as in our request. */
static int dtls13_entry(wired_span b, wired_span* der) {
  wired_span     context;
  tls_cert_entry c  = {0};
  int            ok = tls_cert_parse(b, &context, &c) && context.n == 0;
  *der              = wired_span_of(c.cert_data, c.cert_len);
  return ok;
}

/* An empty list is a client without a certificate: *der stays empty. */
static int dtls13_first_cert(wired_span b, wired_span* der) {
  *der = wired_span_of(b.p, 0);
  return bytes_span_eq(b, wired_span_of((const u8*)"\0\0\0\0", 4)) ||
         dtls13_entry(b, der);
}

int dtls13_cert(dtls_run* r, const dtlsmsg_whole* m) {
  wired_span der;
  if (!dtls13_first_cert(dtls_body(m), &der)) {
    return DTLS_A_DECODE;
  }
  dtls_th_add(r->d, m->raw);
  return dtls_peer_cert(r->d, der);
}

/* The client's signed content differs from the server's in the six letters
 * after "TLS 1.3, " (RFC 9846 4.5.2; RFC 9147 keeps the string). */
int dtls13_verify(dtls_run* r, const dtlsmsg_whole* m) {
  u8  h[32], content[CVECDSA_CONTENT_MAX];
  int a;
  dtls_th_hash(r->d, h);
  a = (int)cvecdsa_signed_content(wired_span_of(h, 32), content);
  bytes_memcpy(content + 64 + 9, "client", 6);
  wired_sha256(content, (usz)a, h);
  a = dtls_peer_verify(r->d, dtls_body(m), h);
  dtls_th_add(r->d, m->raw);
  return a;
}

/* RFC 9147 6.1: epoch 3 both ways. */
static void dtls13_up(dtls* d) {
  dtlsrec_key13(d->rec.rx, d->rx_secret, 3);
  dtlsrec_key13(d->rec.tx, d->tx_secret, 3);
  bytes_wipe(d->secret, sizeof d->secret);
  d->rx_epoch = d->tx_epoch = 3;
  d->state                  = DTLS_UP;
  d->ack.now                = 1; /* RFC 9147 5.7: nothing else answers it */
}

int dtls13_finished(dtls_run* r, const dtlsmsg_whole* m) {
  u8         h[32], v[32];
  wired_span b = dtls_body(m);
  if (b.n != 32) {
    return DTLS_A_DECODE;
  }
  dtls_th_hash(r->d, h);
  dtlskdf_finished13(r->d->secret, h, v);
  if (ct_diff32(v, b.p)) {
    return DTLS_A_DECRYPT;
  }
  dtls13_up(r->d);
  return 0;
}
