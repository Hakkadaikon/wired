#include "common/bytes/util/bytes.h"
#include "test.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"
#include "tlss_drive.h"
#include "tlss_fixture.h"

/* tlss after the handshake (RFC 9846 4.7.3 KeyUpdate, 5 ChangeCipherSpec,
 * 5.5 key usage limit, 6 alerts), driven by tlsc over tlss_drive.h. */

static const u8 tlsspt_ku0[5] = {24, 0, 0, 1, 0};
static const u8 tlsspt_ku1[5] = {24, 0, 0, 1, 1};

/* An open pair with an empty link. */
static void tlsspt_open(void) {
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_s.state == TLSS_OPEN);
}

static int tlsspt_fails(u8 alert) {
  return tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR && tlsst_s.alert == alert;
}

/* RFC 9846 4.7.3: a KeyUpdate before the client Finished is
 * unexpected_message. */
static void test_tlss_keyupdate_before_open_unexpected(void) {
  tlsrec_dir d;
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlsst_l.s2c.len = 0;
  d               = tlsst_s.rd;
  tlsrec_seal(&d, 22, wired_span_of(tlsspt_ku0, 5), &tlsst_l.c2s);
  CHECK(tlsspt_fails(10));
}

/* RFC 9846 4.7.3: KeyUpdate(update_not_requested) advances the read key
 * and is not answered. */
static void test_tlss_keyupdate_rx_advances(void) {
  tlsspt_open();
  tlsst_cli_seal(22, tlsspt_ku0, 5);
  tlsrec_ku_next(&tlsst_c.wr, tlsst_c.c_ap);
  tlsst_cli_seal(23, (const u8*)"z", 1);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlsst_l.s2c.len == 0);
  CHECK(tlsst_eq(tlsst_l.sapp, "z"));
}

/* RFC 9846 4.7.3: update_requested gets exactly one
 * KeyUpdate(update_not_requested) under the old write key; the server's
 * next record is under the next key. */
static void test_tlss_keyupdate_requested_answers_once(void) {
  tlsrec_dir old;
  u8         t[4], type;
  wired_span body;
  tlsspt_open();
  old = tlsst_c.rd;
  tlsst_cli_seal(22, tlsspt_ku1, 5);
  tlsrec_ku_next(&tlsst_c.wr, tlsst_c.c_ap);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlsst_l.s2c.len == 27);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 1);
  CHECK(tlsst_s.wr.seq == 0);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsrec_open(&old, wired_mspan_of(tlsst_s2c, 27), &type, &body));
  CHECK(type == 22);
  CHECK(bytes_span_eq(body, wired_span_of(tlsspt_ku0, 5)));
  tlss_seal(&tlsst_s, wired_span_of((const u8*)"a", 1), &tlsst_l.s2c);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.capp, "a"));
}

static void test_tlss_keyupdate_bad_value_illegal_parameter(void) {
  static const u8 ku2[5] = {24, 0, 0, 1, 2};
  tlsspt_open();
  tlsst_cli_seal(22, ku2, 5);
  CHECK(tlsspt_fails(47));
}

/* RFC 9846 5.5: the record that would reach TLSREC_SEAL_LIMIT is a
 * KeyUpdate under the old key; the data follows under the next key. */
static void test_tlss_rekey_before_limit(void) {
  u8 t[4];
  tlsspt_open();
  tlsst_s.wr.seq = TLSREC_SEAL_LIMIT - 1;
  tlsst_c.rd.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"a", 1), &tlsst_l.s2c) ==
      27 + 23);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 2);
  CHECK(tlsst_rec(tlsst_l.s2c.p, 0).n == 5 + 1 + 16);
  CHECK(tlsst_s.wr.seq == 1);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_c.state == TLSC_OPEN);
  CHECK(tlsst_eq(tlsst_l.capp, "a"));
}

/* Without room for both records nothing is written and no key changes. */
static void test_tlss_rekey_needs_room_for_both(void) {
  u8         buf[27 + 22 - 1];
  wired_obuf o = obuf_of(buf, sizeof buf);
  tlsspt_open();
  tlsst_s.wr.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(tlss_seal(&tlsst_s, wired_span_of((const u8*)"a", 1), &o) == 0);
  CHECK(o.len == 0 && tlsst_s.wr.seq == TLSREC_SEAL_LIMIT - 1);
}

/* A pt over TLSREC_PLAIN_MAX at the limit writes nothing and keeps the
 * key. */
static void test_tlss_rekey_refuses_oversize(void) {
  static u8 big[TLSREC_PLAIN_MAX + 1];
  tlsspt_open();
  tlsst_s.wr.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(tlss_seal(&tlsst_s, wired_span_of(big, sizeof big), &tlsst_l.s2c) == 0);
  CHECK(tlsst_l.s2c.len == 0 && tlsst_s.wr.seq == TLSREC_SEAL_LIMIT - 1);
}

/* RFC 9846 4.7.3: a burst of update_requested while the server is silent
 * gets one answer; after application data the next request is answered
 * again. */
static void tlsspt_cli_ku1(void) {
  tlsst_cli_seal(22, tlsspt_ku1, 5);
  tlsrec_ku_next(&tlsst_c.wr, tlsst_c.c_ap);
}

static void test_tlss_keyupdate_burst_answered_once(void) {
  tlsspt_open();
  tlsspt_cli_ku1();
  tlsspt_cli_ku1();
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlsst_l.s2c.len == 27);
  tlss_fixture_to_cli(&tlsst_l);
  tlss_seal(&tlsst_s, wired_span_of((const u8*)"a", 1), &tlsst_l.s2c);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.capp, "a"));
  tlsspt_cli_ku1();
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlsst_l.s2c.len == 27);
}

/* RFC 9846 6: the secrets and keys of a failed connection are forgotten,
 * whether we sent the fatal alert or received it. */
static int tlsspt_ap_forgotten(void) {
  return tlsst_zero(tlsst_s.c_ap, sizeof tlsst_s.c_ap) &&
         tlsst_zero(tlsst_s.s_ap, sizeof tlsst_s.s_ap);
}

static int tlsspt_forgotten(void) {
  return tlsspt_ap_forgotten() &&
         tlsst_zero(tlsst_s.c_hs, sizeof tlsst_s.c_hs) &&
         tlsst_zero(&tlsst_s.rd, sizeof tlsst_s.rd) &&
         tlsst_zero(&tlsst_s.wr, sizeof tlsst_s.wr);
}

static int tlsspt_hs_forgotten(void) {
  const sdrv* d = &tlsst_s.drv;
  return tlsst_zero(d->hs_secret, sizeof d->hs_secret) &&
         tlsst_zero(d->s_hs_traffic, sizeof d->s_hs_traffic) &&
         tlsst_zero(d->server_priv, sizeof d->server_priv);
}

/* A wrong client Finished (decrypt_error, after the flight) leaves no
 * handshake or traffic secret behind. */
static void test_tlss_forgets_hs_secrets_on_bad_fin(void) {
  tlsrec_dir open_d, seal_d;
  u8         type, fin[36];
  wired_span body;
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlss_fixture_to_cli(&tlsst_l);
  tlsst_l.s2c.len = 0;
  open_d          = tlsst_s.rd;
  seal_d          = tlsst_s.rd;
  CHECK(tlsrec_open(
      &open_d, wired_mspan_of(tlsst_l.c2s.p, tlsst_l.c2s.len), &type, &body));
  bytes_memcpy(fin, body.p, 36);
  fin[35] ^= 1;
  tlsst_l.c2s.len = 0;
  tlsrec_seal(&seal_d, 22, wired_span_of(fin, 36), &tlsst_l.c2s);
  CHECK(tlsspt_fails(51));
  CHECK(tlsspt_forgotten());
  CHECK(tlsspt_hs_forgotten());
}

/* An out with no room for SH + CCS + the flight fails internal_error
 * after the handshake secret was derived, and forgets it (RFC 9846 6). */
static void test_tlss_forgets_hs_secrets_on_big_flight(void) {
  tlsst_std();
  tlsst_l.s2c.cap = 200;
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR && tlsst_s.alert == 80);
  CHECK(tlsspt_hs_forgotten());
}

static void test_tlss_forgets_secrets_on_error(void) {
  static const u8 ku2[5]  = {24, 0, 0, 1, 2};
  static const u8 fatal[] = {2, 40};
  tlsspt_open();
  tlsst_cli_seal(22, ku2, 5);
  CHECK(tlsspt_fails(47));
  CHECK(tlsst_l.s2c.len == 24);
  CHECK(tlsspt_forgotten());
  tlsspt_open();
  tlsst_cli_seal(21, fatal, 2);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsspt_forgotten());
}

/* close_notify and a fatal alert still go out on the last sequence
 * number. */
static void test_tlss_close_and_alert_at_limit(void) {
  tlsspt_open();
  tlsst_s.wr.seq = TLSREC_SEAL_LIMIT - 1;
  tlsst_c.rd.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(tlss_close(&tlsst_s, &tlsst_l.s2c) == 24);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_c.state == TLSC_CLOSED);
  tlsspt_open();
  tlsst_s.wr.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(tlss_alert(&tlsst_s, 80, &tlsst_l.s2c) == 24);
}

/* RFC 9846 5: a ChangeCipherSpec between the ClientHello and the client
 * Finished is dropped. */
static void test_tlss_ccs_dropped_during_hs(void) {
  u8  fin[64];
  usz n;
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlss_fixture_to_cli(&tlsst_l);
  n = tlsst_l.c2s.len;
  bytes_memcpy(fin, tlsst_l.c2s.p, n);
  tlsst_l.c2s.len = 0;
  tlsst_plain(20, 3, wired_span_of((const u8*)"\x01", 1));
  bytes_memcpy(tlsst_l.c2s.p + tlsst_l.c2s.len, fin, n);
  tlsst_l.c2s.len += n;
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
}

/* RFC 9846 6.1: after close_notify the read side stays closed: a later
 * valid record yields nothing. */
static void test_tlss_close_notify_then_ignore(void) {
  tlsspt_open();
  tlsc_close(&tlsst_c, &tlsst_l.c2s);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_CLOSED);
  tlsst_cli_seal(23, (const u8*)"z", 1);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_CLOSED);
  CHECK(tlsst_l.sapp.len == 0 && tlsst_l.s2c.len == 0);
}

/* RFC 9846 6.2: a fatal alert ends the connection unanswered; an unknown
 * alert is an error alert too. */
static void tlsspt_alert_ends(u8 level, u8 desc) {
  const u8 a[2] = {level, desc};
  tlsspt_open();
  tlsst_cli_seal(21, a, 2);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_l.s2c.len == 0);
  CHECK(tlss_last_alert(&tlsst_s) == desc);
}

static void test_tlss_fatal_alert_terminates(void) { tlsspt_alert_ends(2, 40); }

static void test_tlss_unknown_alert_terminates(void) {
  tlsspt_alert_ends(1, 255);
}

/* RFC 9846 5.1: zero-length handshake fragments are unexpected_message,
 * in plaintext and protected. */
static void test_tlss_empty_handshake_record_unexpected(void) {
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(22, 1, wired_span_of(0, 0));
  CHECK(tlsspt_fails(10));
  CHECK(tlsst_plain_alert(10));
  tlsspt_open();
  tlsst_cli_seal(22, 0, 0);
  CHECK(tlsspt_fails(10));
}

/* RFC 9846 5.4: an inner plaintext of zeros only is unexpected_message,
 * not bad_record_mac. */
static void test_tlss_all_zero_inner_unexpected(void) {
  static const u8 zero[3];
  tlsspt_open();
  tlsst_cli_seal(0, zero, 3);
  CHECK(tlsspt_fails(10));
}

/* RFC 9846 5: an unknown inner content type is unexpected_message (the
 * outer one: test_tlss_unknown_content_type). */
static void test_tlss_unknown_content_type_unexpected(void) {
  tlsspt_open();
  tlsst_cli_seal(24, (const u8*)"x", 1);
  CHECK(tlsspt_fails(10));
}

void test_tlss_post(void) {
  test_tlss_keyupdate_before_open_unexpected();
  test_tlss_keyupdate_rx_advances();
  test_tlss_keyupdate_requested_answers_once();
  test_tlss_keyupdate_bad_value_illegal_parameter();
  test_tlss_rekey_before_limit();
  test_tlss_rekey_needs_room_for_both();
  test_tlss_rekey_refuses_oversize();
  test_tlss_keyupdate_burst_answered_once();
  test_tlss_forgets_secrets_on_error();
  test_tlss_forgets_hs_secrets_on_bad_fin();
  test_tlss_forgets_hs_secrets_on_big_flight();
  test_tlss_close_and_alert_at_limit();
  test_tlss_ccs_dropped_during_hs();
  test_tlss_close_notify_then_ignore();
  test_tlss_fatal_alert_terminates();
  test_tlss_unknown_alert_terminates();
  test_tlss_empty_handshake_record_unexpected();
  test_tlss_all_zero_inner_unexpected();
  test_tlss_unknown_content_type_unexpected();
}
