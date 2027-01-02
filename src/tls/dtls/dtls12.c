#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/x25519.h"

/* DTLS 1.2 server, the client's second flight (RFC 6347 4.2.4, messages of
 * RFC 5246 7.4) and the keys. */

/* certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1>; the first is the
 * client's own. *der stays empty for an empty list. */
static int dtls12_entry(wired_span list, wired_span* der) {
  usz n;
  if (list.n < 3) {
    return 0;
  }
  n    = dtls_get24(list.p);
  *der = wired_span_of(list.p + 3, n);
  return n <= list.n - 3;
}

static int dtls12_list_ok(wired_span b) {
  return b.n >= 3 && dtls_get24(b.p) == b.n - 3;
}

static int dtls12_first_cert(wired_span b, wired_span* der) {
  *der = wired_span_of(b.p, 0);
  return dtls12_list_ok(b) &&
         (b.n == 3 || dtls12_entry(bytes_sub(b, 3, b.n), der));
}

int dtls12_cert(dtls_run* r, const dtlsmsg_whole* m) {
  wired_span der;
  if (!dtls12_first_cert(dtls_body(m), &der)) {
    return DTLS_A_DECODE;
  }
  dtls_th_add(r->d, m->raw);
  return dtls_peer_cert(r->d, der);
}

/* RFC 5246 6.3: server_random first here. */
static void dtls12_keys(dtls* d) {
  u8          seed[64], kb[40];
  wired_mspan k = wired_mspan_of(kb, sizeof kb);
  bytes_memcpy(seed, d->randoms + 32, 32);
  bytes_memcpy(seed + 32, d->randoms, 32);
  dtlskdf_prf12(
      wired_span_of(d->secret, 48), "key expansion", wired_span_of(seed, 64),
      k);
  dtlsrec_key12(d->rec.rx, kb, kb + 32);
  dtlsrec_key12(d->rec.tx, kb + 16, kb + 36);
  bytes_wipe(kb, sizeof kb);
}

/* RFC 5705 4 without a context: client_random first. */
static void dtls12_srtp(dtls* d) {
  u8 km[60];
  dtlskdf_prf12(
      wired_span_of(d->secret, 48), "EXTRACTOR-dtls_srtp",
      wired_span_of(d->randoms, 64),
      wired_mspan_of(km, dtls_srtp_len(d->srtp.profile)));
  dtls_srtp_split(&d->srtp, km);
  bytes_wipe(km, sizeof km);
}

/* RFC 7627 4: the session hash covers ClientHello..ClientKeyExchange. */
static void dtls12_master(dtls* d, const u8 pms[32]) {
  u8 h[32];
  dtls_th_hash(d, h);
  dtlskdf_prf12(
      wired_span_of(pms, 32), "extended master secret", wired_span_of(h, 32),
      wired_mspan_of(d->secret, 48));
  dtls12_keys(d);
  dtls12_srtp(d);
}

/* RFC 8422 5.7: one length-prefixed X25519 key. */
static int dtls12_point_ok(wired_span b) { return b.n == 33 && b.p[0] == 32; }

int dtls12_kex(dtls_run* r, const dtlsmsg_whole* m) {
  dtls*      d = r->d;
  wired_span b = dtls_body(m);
  u8         pms[32];
  if (!dtls12_point_ok(b)) {
    return DTLS_A_DECODE;
  }
  if (!wired_x25519(pms, d->eph, b.p + 1)) {
    return DTLS_A_ILLEGAL;
  }
  dtls_th_add(d, m->raw);
  dtls12_master(d, pms);
  bytes_wipe(pms, sizeof pms);
  bytes_wipe(d->eph, sizeof d->eph);
  return 0;
}

/* RFC 5246 7.4.8. The signature covers our random, so a valid one also
 * proves that the client receives what we send. */
int dtls12_verify(dtls_run* r, const dtlsmsg_whole* m) {
  u8  h[32];
  int a;
  dtls_th_hash(r->d, h);
  a               = dtls_peer_verify(r->d, dtls_body(m), h);
  r->d->validated = a == 0;
  dtls_th_add(r->d, m->raw);
  return a;
}

static void dtls12_verify_data(const dtls* d, const char* label, u8 out[12]) {
  u8 h[32];
  dtls_th_hash(d, h);
  dtlskdf_prf12(
      wired_span_of(d->secret, 48), label, wired_span_of(h, 32),
      wired_mspan_of(out, 12));
}

/* ChangeCipherSpec and Finished; sent again only when asked. */
static void dtls12_last_flight(dtls_run* r) {
  static const u8 head[4] = {HS_FINISHED, 0, 0, 12};
  dtls*           d       = r->d;
  u8              v[12];
  wired_obuf      o;
  dtls12_verify_data(d, "server finished", v);
  dtlsfl_begin(&d->out);
  dtlsfl_add_ccs(&d->out);
  o = dtlsfl_room(&d->out);
  dtls_put(&o, head, sizeof head);
  dtls_put(&o, v, sizeof v);
  dtls_emit(d, o.len, 1);
  dtls_flight(r);
}

int dtls12_finished(dtls_run* r, const dtlsmsg_whole* m) {
  dtls*      d = r->d;
  wired_span b = dtls_body(m);
  u8         v[12];
  if (b.n != sizeof v) {
    return DTLS_A_DECODE;
  }
  dtls12_verify_data(d, "client finished", v);
  if (ct_diffn(v, b.p, sizeof v)) {
    return DTLS_A_DECRYPT;
  }
  dtls_th_add(d, m->raw);
  dtlsfl_answered(&d->out, r->now);
  d->state    = DTLS_UP;
  d->tx_epoch = 1;
  dtls12_last_flight(r);
  bytes_wipe(d->secret, sizeof d->secret);
  return 0;
}

/* RFC 8827 6.5: no renegotiation. Nothing else may come. */
int dtls12_late(dtls_run* r, const dtlsmsg_whole* m) {
  if (m->type != HS_CLIENT_HELLO) {
    return DTLS_A_UNEXPECTED;
  }
  dtls_alert(r, DTLS_A_WARNING, DTLS_A_NO_RENEG);
  return 0;
}
