#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"

/* The cookie exchange without state (RFC 9147 5.1, RFC 6347 4.2.1): what
 * both versions share, and HelloVerifyRequest. */

#define DTLS_HS_VERIFY_REQUEST 3

int dtls_listening(const dtls* d) {
  return !d->cfg.skip_cookie && d->rec.mode == DTLSREC_MODE_NONE;
}

static int dtls_addr_ok(wired_span addr) {
  return addr.n > 0 && addr.n <= DTLSCK_ADDR;
}

int dtls_cookie_ready(const dtls* d) {
  return d->cfg.skip_cookie || (d->cfg.cookies && dtls_addr_ok(d->cfg.addr));
}

/* RFC 6347 4.2.1: version, random, session_id, cipher_suites and
 * compression_methods must come back unchanged; RFC 9846 4.2.2 asks the same
 * of 1.3. Everything before the extensions, then, but the cookie. */
static void dtls_ck_hello(const dtls_ch* ch, const dtlsmsg_whole* m, u8* out) {
  wired_span front = dtls_body(m);
  const u8*  tail  = ch->suites.p - 2;
  sha256_ctx c;
  sha256_init(&c);
  sha256_update(&c, front.p, (usz)(ch->cookie.p - front.p) - 1);
  sha256_update(&c, tail, (usz)(ch->comp.p + ch->comp.n - tail));
  sha256_final(&c, out);
}

dtlsck_of dtls_cookie_begin(
    dtls* d, const dtls_ch* ch, const dtlsmsg_whole* m, u8 version) {
  dtlsck_of of = {.addr = d->cfg.addr, .version = version};
  dtls_ck_hello(ch, m, of.hello);
  sha256_init(&d->th);
  d->out.seq = be_get_be16(m->raw.p + 4);
  return of;
}

void dtls_cookie_ask(dtls_run* r, const dtlsmsg_whole* m, wired_span tls) {
  u8         b[DTLSMSG_HDR + 128];
  wired_obuf o = obuf_of(b, sizeof b);
  dtls_put(&o, tls.p, 4);
  dtls_put(&o, m->raw.p + 4, 2);
  dtls_put24(&o, 0);
  dtls_put(&o, tls.p + 1, 3);
  dtls_put(&o, tls.p + 4, tls.n - 4);
  dtls_record(r, DTLSREC_HS, 0, wired_span_of(b, o.len));
  r->refused = 1;
}

/* RFC 6347 4.2.1: server_version is 1.0 whatever follows. */
static int dtls_verify_request(
    dtls_run* r, const dtlsmsg_whole* m, const dtlsck_of* of) {
  u8 b[7 + 32] = {DTLS_HS_VERIFY_REQUEST, 0, 0, 35, 0xfe, 0xff, 32};
  if (!dtlsck_make(r->d->cfg.cookies, r->now, of, b + 7)) {
    return DTLS_A_INTERNAL;
  }
  dtls_cookie_ask(r, m, wired_span_of(b, sizeof b));
  return 0;
}

static int dtls_ck_good12(dtls_run* r, const dtls_ch* ch, const dtlsck_of* of) {
  return ch->cookie.n == 32 &&
         dtlsck_good(r->d->cfg.cookies, r->now, of, ch->cookie.p);
}

/* A wrong cookie counts as none (RFC 6347 4.2.1). */
static int dtls_cookie12_on(
    dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  dtlsck_of of = dtls_cookie_begin(r->d, ch, m, 12);
  if (!dtls_ck_good12(r, ch, &of)) {
    return dtls_verify_request(r, m, &of);
  }
  r->d->reached = 1;
  return 0;
}

int dtls_cookie12(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  return r->d->cfg.skip_cookie ? 0 : dtls_cookie12_on(r, ch, m);
}
