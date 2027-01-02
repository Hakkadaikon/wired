#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/hrr/hrr_build.h"

/* The cookie of DTLS 1.3 (RFC 9147 5.1, RFC 9846 4.3.2): in a
 * HelloRetryRequest and an extension of the second ClientHello. It holds the
 * hash of the first one and the code over it, which is all the transcript
 * needs (RFC 9846 4.1). */

#define DTLS_CK13 64 /* hash | code */
#define DTLS_HRR_LEN (56 + DTLS_CK13)

/* RFC 9846 4.2.4, RFC 9147 5.4: a ServerHello with the fixed random,
 * supported_versions and the cookie. */
static void dtls_hrr(const u8 cookie[DTLS_CK13], u8 out[DTLS_HRR_LEN]) {
  static const u8 a[6]  = {2, 0, 0, DTLS_HRR_LEN - 4, 0xfe, 0xfd};
  static const u8 b[18] = {
      0, 0x13,     0x01, 0,    0, DTLS_CK13 + 12,  0, 43,
      0, 2,        0xfe, 0xfc, 0, DTLS_EXT_COOKIE, 0, DTLS_CK13 + 2,
      0, DTLS_CK13};
  bytes_memcpy(out, a, 6);
  bytes_memcpy(out + 6, hrr_random, 32);
  bytes_memcpy(out + 38, b, 18);
  bytes_memcpy(out + 56, cookie, DTLS_CK13);
}

/* Transcript-Hash(ClientHello1) (RFC 9147 5.2: without the DTLS fields). */
static void dtls_ck_first(const dtlsmsg_whole* m, u8 out[32]) {
  wired_span body = dtls_body(m);
  sha256_ctx c;
  sha256_init(&c);
  sha256_update(&c, m->raw.p, 4);
  sha256_update(&c, body.p, body.n);
  sha256_final(&c, out);
}

static int dtls_ck_ask13(dtls_run* r, const dtlsmsg_whole* m, dtlsck_of* of) {
  u8 cookie[DTLS_CK13], msg[DTLS_HRR_LEN];
  dtls_ck_first(m, of->first);
  bytes_memcpy(cookie, of->first, 32);
  if (!dtlsck_make(r->d->cfg.cookies, r->now, of, cookie + 32)) {
    return DTLS_A_INTERNAL;
  }
  dtls_hrr(cookie, msg);
  dtls_cookie_ask(r, m, wired_span_of(msg, sizeof msg));
  return 0;
}

/* RFC 9846 4.1: message_hash in place of the first ClientHello, then the
 * HelloRetryRequest, which the cookie lets us write again. */
static void dtls_ck_transcript(dtls* d, const u8 cookie[DTLS_CK13]) {
  static const u8 head[4] = {254, 0, 0, 32};
  u8              msg[DTLS_HRR_LEN];
  dtls_hrr(cookie, msg);
  sha256_update(&d->th, head, 4);
  sha256_update(&d->th, cookie, 32);
  sha256_update(&d->th, msg, sizeof msg);
}

static int dtls_ck_good13(dtls_run* r, const u8* cookie, dtlsck_of* of) {
  bytes_memcpy(of->first, cookie, 32);
  return dtlsck_good(r->d->cfg.cookies, r->now, of, cookie + 32);
}

static int dtls_ck_shape13(wired_span e) {
  return e.n == 2 + DTLS_CK13 && be_get_be16(e.p) == DTLS_CK13;
}

/* RFC 9147 5.1: a wrong cookie is an illegal_parameter. */
static int dtls_ck_take13(dtls_run* r, wired_span e, dtlsck_of* of) {
  if (!dtls_ck_shape13(e) || !dtls_ck_good13(r, e.p + 2, of)) {
    return DTLS_A_ILLEGAL;
  }
  r->d->reached = 1;
  dtls_ck_transcript(r->d, e.p + 2);
  return 0;
}

static int dtls_cookie13_on(
    dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  wired_span e;
  dtlsck_of  of = dtls_cookie_begin(r->d, ch, m, 13);
  return dtls_ch_ext(ch, DTLS_EXT_COOKIE, &e) ? dtls_ck_take13(r, e, &of)
                                              : dtls_ck_ask13(r, m, &of);
}

int dtls_cookie13(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  return r->d->cfg.skip_cookie ? 0 : dtls_cookie13_on(r, ch, m);
}
