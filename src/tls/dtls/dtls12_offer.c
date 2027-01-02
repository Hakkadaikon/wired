#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/ext_algs.h"

/* Is this a ClientHello DTLS 1.2 can go on with? */

/* RFC 7627 5: required here, since the SRTP keys come from the exporter. */
static int dtls12_ems(const dtls_ch* ch) {
  wired_span e;
  if (!dtls_ch_ext(ch, DTLS_EXT_EMS, &e)) {
    return DTLS_A_HANDSHAKE;
  }
  return e.n ? DTLS_A_DECODE : 0;
}

/* RFC 8422 5.1.2: when sent, ec_point_formats lists uncompressed. */
static int dtls12_points_has0(wired_span e) {
  return e.n >= 2 && e.p[0] == e.n - 1 && bytes_find(e, 1, 0) < e.n;
}

static int dtls12_points_ok(const dtls_ch* ch) {
  wired_span e;
  return !dtls_ch_ext(ch, DTLS_EXT_POINTS, &e) || dtls12_points_has0(e);
}

/* RFC 5746 3.6: a first ClientHello renegotiates nothing. */
static int dtls12_reneg_ok(const dtls_ch* ch) {
  wired_span e;
  return !dtls_ch_ext(ch, DTLS_EXT_RENEG, &e) || (e.n == 1 && e.p[0] == 0);
}

/* RFC 8422 5.1: our certificate's curve is listed too. */
static int dtls12_curve_ok(const dtls_ch* ch) {
  wired_span g;
  return dtls_ch_ext(ch, DTLS_EXT_GROUPS, &g) &&
         tls_ext_groups_has(g.p - 4, g.n + 4, GROUP_SECP256R1);
}

static int dtls12_suite_ok(const dtls_ch* ch) {
  return dtls_list16(ch->suites, DTLS_SUITE12) && dtls_ch_algs(ch) &&
         dtls12_curve_ok(ch);
}

static int dtls12_agrees(const dtls_ch* ch) {
  return dtls_need(
      dtls12_reneg_ok(ch) && dtls12_suite_ok(ch), DTLS_A_HANDSHAKE);
}

static int dtls12_check(const dtls_ch* ch) {
  int a = dtls_need(dtls12_points_ok(ch), DTLS_A_ILLEGAL);
  a     = a ? a : dtls12_agrees(ch);
  return a ? a : dtls12_ems(ch);
}

/* The random ends with the sign that a 1.3 client was not given 1.3 (RFC
 * 9147 5.3, RFC 9846 4.2.3). */
static int dtls12_random(dtls* d, const dtls_ch* ch) {
  bytes_memcpy(d->randoms, ch->random, 32);
  bytes_memcpy(d->randoms + 56, "DOWNGRD\x01", 8);
  return rng_bytes(d->randoms + 32, 24);
}

static int dtls12_answer_all(
    dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  dtls* d         = r->d;
  d->rec.mode     = DTLSREC_MODE_12;
  d->rx_epoch     = 1;
  d->srtp.profile = ch->profile;
  dtls_th_add(d, m->raw);
  if (!dtls12_build(d, ch)) {
    return DTLS_A_INTERNAL;
  }
  dtls_flight(r);
  return 0;
}

static int dtls12_go(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  int a = dtls_need(dtls12_random(r->d, ch), DTLS_A_INTERNAL);
  return a ? a : dtls12_answer_all(r, ch, m);
}

int dtls12_accept(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m) {
  int a = dtls12_check(ch);
  a     = a ? a : dtls_cookie12(r, ch, m);
  return (a | r->refused) ? a : dtls12_go(r, ch, m);
}
