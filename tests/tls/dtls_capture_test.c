#include "dtls_captures.h"
#include "dtls_client.h"

/* Real browsers' flights against this server's half of the handshake: the
 * bytes of an independent peer, so a shared mistake cannot cancel out. */

/* The server as it was when it had sent its first flight. */
static void dtlscapt_resume(const dtlscap* c) {
  dtls* d = &dtlst_s;
  dtlst_start(c->mode == DTLSREC_MODE_13);
  d->cfg.peer_fp  = c->fp;
  d->rec.mode     = c->mode;
  d->in.next      = 1 + c->asked;
  d->srtp.profile = c->profile;
  d->th.total     = c->total;
  d->th.buf_len   = (usz)(c->total % 64);
  for (usz i = 0; i < 8; i++) {
    d->th.h[i] = be_get_be32(c->h + 4 * i);
  }
  bytes_memcpy(d->th.buf, c->buf, 64);
  bytes_memcpy(d->eph, c->eph, 32);
  bytes_memcpy(d->randoms, c->randoms, 64);
  d->rx_epoch = 1;
  if (c->mode == DTLSREC_MODE_13) {
    bytes_memcpy(d->secret, c->secret, 32);
    bytes_memcpy(d->rx_secret, c->rx_secret, 32);
    dtlsrec_key13(d->rec.rx, c->secret, 2);
    d->rx_epoch = d->tx_epoch = 2;
  }
}

static usz dtlscapt_total(const dtlscap* c) {
  return c->len[0] + c->len[1] + c->len[2] + c->len[3];
}

/* Play the capture with the byte at flip (none: -1) changed. */
static void dtlscapt_play(const dtlscap* c, long flip) {
  static u8 b[4096];
  usz       at = 0;
  dtlscapt_resume(c);
  bytes_memcpy(b, c->dg, dtlscapt_total(c));
  if (flip >= 0) {
    b[flip] ^= 1;
  }
  for (usz i = 0; i < 4 && c->len[i]; i++) {
    dtlst_put_dg(b + at, c->len[i]);
    at += c->len[i];
  }
}

/* The keys pinned for 1.2 come from the capture's own run, where they also
 * opened the browser's SRTP packets (or matched s_client's exporter). */
static int dtlscapt_srtp_ok(const dtlscap* c) {
  dtls_srtp s;
  usz       n = c->profile == 7 ? 12 : 14;
  return dtls_srtp_keys(&dtlst_s, &s) &&
         bytes_span_eq(
             wired_span_of(s.client_key, 16), wired_span_of(c->ck, 16)) &&
         bytes_span_eq(
             wired_span_of(s.server_key, 16), wired_span_of(c->sk, 16)) &&
         bytes_span_eq(
             wired_span_of(s.client_salt, n), wired_span_of(c->cs, n)) &&
         bytes_span_eq(
             wired_span_of(s.server_salt, n), wired_span_of(c->ss, n));
}

/* 9147-108, 5246-064, -068, 8122-001: certificate, signature, Finished */
static void test_dtls_capture_completes(void) {
  dtlscapt_play(&dtlscap_chrome, -1);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  dtlscapt_play(&dtlscap_firefox, -1);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  dtlscapt_play(&dtlscap_ff12, -1);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlscapt_srtp_ok(&dtlscap_ff12));
  dtlscapt_play(&dtlscap_openssl12, -1);
  CHECK(
      dtls_state(&dtlst_s) == DTLS_UP && dtlscapt_srtp_ok(&dtlscap_openssl12));
  dtlscapt_play(&dtlscap_chrome12, -1);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlscapt_srtp_ok(&dtlscap_chrome12));
  dtlscapt_play(&dtlscap_chrome146, -1);
  CHECK(
      dtls_state(&dtlst_s) == DTLS_UP && dtlscapt_srtp_ok(&dtlscap_chrome146));
  dtlscapt_play(&dtlscap_wolfssl13, -1);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
  dtlscapt_play(&dtlscap_openssl12ck, -1);
  CHECK(
      dtls_state(&dtlst_s) == DTLS_UP &&
      dtlscapt_srtp_ok(&dtlscap_openssl12ck));
}

/* No changed bit anywhere in a 1.3 flight completes the handshake, nor
 * does one end it: the record is dropped. */
static void test_dtls_capture_13_flipped(void) {
  for (usz i = 0; i < dtlscapt_total(&dtlscap_chrome); i += 7) {
    dtlscapt_play(&dtlscap_chrome, (long)i);
    CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE && dtlst_w.apps == 0);
  }
}

/* Another offer's fingerprint: 8122-009, -012 */
static void test_dtls_capture_other_fingerprint(void) {
  static const dtlscap* const all[4] = {
      &dtlscap_chrome, &dtlscap_firefox, &dtlscap_ff12, &dtlscap_openssl12};
  for (usz i = 0; i < 4; i++) {
    dtlscap c = *all[i];
    c.fp[31] ^= 1;
    dtlscapt_play(&c, -1);
    CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
  }
}

/* The second ClientHello of c at a server that has only the secret; ms after
 * it was made, with the byte at flip (none: -1) changed. */
static void dtlscapt_cookie(const dtlscap_ck* c, u64 ms, long flip) {
  dtlsck   ck  = {.live = 1};
  dtls_cfg cfg = dtlst_cfg;
  u8       b[512];
  dtlst_start(1);
  ck.born         = dtlst_now - ms;
  cfg.skip_cookie = 0;
  cfg.cookies     = &ck;
  cfg.addr        = wired_span_of(c->addr, 6);
  bytes_memcpy(ck.secret[0], c->secret, 32);
  dtls_init(&dtlst_s, &cfg);
  bytes_memcpy(b, c->hello, c->n);
  if (flip >= 0) {
    b[flip] ^= 1;
  }
  dtlst_put_dg(b, c->n);
}

/* 9147-048, 6347-024: real clients gave the cookie back in a ClientHello
 * that this server takes, without having seen the first. With a byte of the
 * random (RFC 6347 4.2.1) changed, or too late, it does not. */
static void test_dtls_capture_cookie(void) {
  static const dtlscap_ck* const all[2] = {
      &dtlscap_wolfssl13_ck, &dtlscap_openssl12ck_ck};
  for (usz i = 0; i < 2; i++) {
    dtlscapt_cookie(all[i], 0, -1);
    CHECK(dtlst_s.rec.mode == (i ? DTLSREC_MODE_12 : DTLSREC_MODE_13));
    dtlscapt_cookie(all[i], 0, DTLSREC_HDR + DTLSMSG_HDR + 2);
    CHECK(dtlst_s.rec.mode == DTLSREC_MODE_NONE);
    dtlscapt_cookie(all[i], 2 * DTLSCK_LIFE_MS, -1);
    CHECK(dtlst_s.rec.mode == DTLSREC_MODE_NONE);
  }
}

void test_dtls_capture(void) {
  dtlst_to = 0;
  test_dtls_capture_cookie();
  test_dtls_capture_completes();
  test_dtls_capture_13_flipped();
  test_dtls_capture_other_fingerprint();
}
