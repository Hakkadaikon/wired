#include "dtls_client.h"

/* The handshake after the server's flight, and the connection, in both
 * versions alike. v13 is 0 for DTLS 1.2, 1 for 1.3. */

#define DTLSPT_BOTH(v13) for (int v13 = 0; v13 < 2; v13++)

static wired_span dtlspt_str(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* Both directions carry data, and the SRTP keys agree. 5764-015, -016, 5705-001
 */
static void test_dtls_handshake_completes(void) {
  DTLSPT_BOTH(v13) {
    dtls_srtp s;
    dtlst_connect(v13);
    CHECK(dtlst_c.cert_ok && dtlst_c.cv_ok && dtlst_c.fin_ok);
    CHECK(dtlst_c.alert == -1 && dtlst_c.ccs == !v13);
    CHECK(dtlst_app_arrives("ping"));
    CHECK(dtls_send(&dtlst_s, dtlspt_str("pong"), &dtlst_io));
    dtlst_read();
    CHECK(bytes_span_eq(
        wired_span_of(dtlst_c.app, dtlst_c.app_n), dtlspt_str("pong")));
    CHECK(dtls_srtp_keys(&dtlst_s, &s) && s.profile == DTLS_SRTP_GCM128);
    CHECK(ct_diffn(s.client_key, dtlst_c.srtp_km, 16) == 0);
    CHECK(ct_diffn(s.server_key, dtlst_c.srtp_km + 16, 16) == 0);
    CHECK(ct_diffn(s.client_salt, dtlst_c.srtp_km + 32, 12) == 0);
    CHECK(ct_diffn(s.server_salt, dtlst_c.srtp_km + 44, 12) == 0);
  }
}

/* 5764-012: 14 salt bytes when only AES-CM is offered */
static void test_dtls_srtp_cm80_keys(void) {
  DTLSPT_BOTH(v13) {
    dtlst_hello_opt o = dtlst_opt();
    dtls_srtp       s;
    o.drop[0] = 14;
    o.add     = wired_span_of((const u8*)"\0\x0e\0\5\0\2\0\1\0", 9);
    dtlst_start(v13);
    dtlst_s.credit = 10000;
    dtlst_hello_with(o);
    dtlst_read();
    dtlst_cert_cli();
    if (!v13) {
      dtlst_kex();
    }
    dtlst_verify(dtlsfx_cli_priv, 0x0403);
    dtlst_ccs();
    dtlst_fin(0);
    CHECK(dtls_srtp_keys(&dtlst_s, &s) && s.profile == DTLS_SRTP_CM80);
    CHECK(ct_diffn(s.client_key, dtlst_c.srtp_km, 16) == 0);
    CHECK(ct_diffn(s.server_key, dtlst_c.srtp_km + 16, 16) == 0);
    CHECK(ct_diffn(s.client_salt, dtlst_c.srtp_km + 32, 14) == 0);
    CHECK(ct_diffn(s.server_salt, dtlst_c.srtp_km + 46, 14) == 0);
  }
}

/* 5246-019, -020, -021: the server's messages and their order */
static void test_dtls_server_flight(void) {
  static const u8 f13[6] = {2, 8, 13, 11, 15, 20};
  static const u8 f12[5] = {2, 11, 12, 13, 14};
  dtlst_to_flight(1);
  CHECK(bytes_span_eq(
      wired_span_of(dtlst_c.types, dtlst_c.types_n), wired_span_of(f13, 6)));
  dtlst_to_flight(0);
  CHECK(bytes_span_eq(
      wired_span_of(dtlst_c.types, dtlst_c.types_n), wired_span_of(f12, 5)));
}

/* 9147-107, -108: the ACK of the client's Finished goes out in epoch 3 and
 * names records 2/0 .. 2/2 */
static void test_dtls13_finished_is_acked(void) {
  wired_span l;
  dtlst_connect(1);
  CHECK(dtlst_c.acks == 1 && dtlst_c.ack_epoch == 3);
  CHECK(dtlsack_parse(wired_span_of(dtlst_c.ack, dtlst_c.ack_n), &l));
  CHECK(l.n == 48);
  for (usz i = 0; i < l.n / 16; i++) {
    CHECK(dtlsack_at(l, i).epoch == 2 && dtlsack_at(l, i).seq == i);
  }
}

/* 8122-012, 5246-058, CVE-2022-29222, ePrint 2026/584: identity */
static void test_dtls_wrong_client_certificate(void) {
  DTLSPT_BOTH(v13) {
    dtlst_to_flight(v13);
    dtlst_cert(wired_span_of(dtlsfx_bad_cert, sizeof dtlsfx_bad_cert));
    CHECK(dtlst_ended(DTLS_FAILED, 42));
    dtlst_to_flight(v13);
    dtlst_cert(wired_span_of(0, 0));
    CHECK(dtlst_ended(DTLS_FAILED, 42));
  }
}

/* The fingerprint may match something that is no P-256 certificate. */
static void test_dtls_unusable_client_certificate(void) {
  u8 fp[32], junk[100] = {0x30, 98};
  DTLSPT_BOTH(v13) {
    dtlst_to_flight(v13);
    wired_sha256(junk, sizeof junk, fp);
    dtlst_s.cfg.peer_fp = fp;
    dtlst_cert(wired_span_of(junk, sizeof junk));
    CHECK(dtlst_ended(DTLS_FAILED, 43));
  }
}

/* CVE-2026-135388: a key that SubjectPublicKeyInfo puts on another curve,
 * in a certificate the fingerprint does name */
static void test_dtls_client_key_of_another_curve(void) {
  static const u8 p256[8] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
  u8              der[sizeof dtlsfx_cli_cert], fp[32];
  usz             at = 0;
  bytes_memcpy(der, dtlsfx_cli_cert, sizeof der);
  while (!bytes_span_eq(wired_span_of(der + at, 8), wired_span_of(p256, 8))) {
    at++;
  }
  der[at + 7] = 6;
  wired_sha256(der, sizeof der, fp);
  DTLSPT_BOTH(v13) {
    dtlst_to_flight(v13);
    dtlst_s.cfg.peer_fp = fp;
    dtlst_cert(wired_span_of(der, sizeof der));
    CHECK(dtlst_ended(DTLS_FAILED, 43));
  }
}

/* Every cut of the Certificate body, and a byte too many */
static void test_dtls_malformed_certificate(void) {
  static u8 b[2048];
  usz       n = sizeof dtlsfx_cli_cert;
  DTLSPT_BOTH(v13) {
    wired_obuf o = obuf_of(b, sizeof b);
    bytes_memset(b, 0, sizeof b);
    if (v13) {
      dtls_put8(&o, 0);
    }
    dtls_put24(&o, (u32)n + 3 + 2 * (u32)v13);
    dtls_put24(&o, (u32)n);
    dtls_put(&o, dtlsfx_cli_cert, n);
    o.len += 2 * (usz)v13;
    for (usz k = 0; k <= o.len + 1; k++) {
      if (k == o.len) {
        continue;
      }
      dtlst_to_flight(v13);
      dtlst_msg(11, v13 ? 2 : 0, wired_span_of(b, k));
      CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
    }
  }
}

/* CVE-2022-29222: Finished straight after the certificate */
static void test_dtls_no_certificate_verify(void) {
  DTLSPT_BOTH(v13) {
    dtlst_to_verify(v13);
    dtlst_ccs();
    dtlst_fin(0);
    CHECK(!dtls_srtp_keys(&dtlst_s, &(dtls_srtp){0}));
    CHECK(dtls_state(&dtlst_s) != DTLS_UP);
    if (v13) {
      CHECK(dtlst_ended(DTLS_FAILED, 10));
    }
  }
}

/* The client leaves its Certificate out entirely */
static void test_dtls_no_certificate(void) {
  dtlst_to_flight(1);
  dtlst_fin(0);
  CHECK(dtlst_ended(DTLS_FAILED, 10));
  dtlst_to_flight(0);
  dtlst_kex();
  CHECK(dtlst_ended(DTLS_FAILED, 10));
}

/* Signed with another key; CVE-2026-135388: another scheme */
static void test_dtls_bad_certificate_verify(void) {
  DTLSPT_BOTH(v13) {
    static const u16 schemes[4] = {0x0804, 0x0401, 0x0503, 0x0203};
    dtlst_to_verify(v13);
    dtlst_verify(dtlsfx_bad_priv, 0x0403);
    CHECK(dtlst_ended(DTLS_FAILED, 51));
    for (usz i = 0; i < 4; i++) {
      dtlst_to_verify(v13);
      dtlst_verify(dtlsfx_cli_priv, schemes[i]);
      CHECK(dtlst_ended(DTLS_FAILED, 47));
    }
  }
}

/* A right signature with a length that is not, and bytes after it */
static void test_dtls_malformed_certificate_verify(void) {
  DTLSPT_BOTH(v13) {
    u8 b[80] = {4, 3, 0, 70};
    for (usz n = 0; n < 78; n++) {
      if (n != 74) {
        dtlst_to_verify(v13);
        dtlst_msg(15, v13 ? 2 : 0, wired_span_of(b, n));
        CHECK(dtlst_ended(DTLS_FAILED, 50));
      }
    }
    dtlst_to_verify(v13);
    dtlst_msg(15, v13 ? 2 : 0, wired_span_of(b, 74));
    CHECK(dtlst_ended(DTLS_FAILED, 51));
  }
}

static void test_dtls_bad_finished(void) {
  DTLSPT_BOTH(v13) {
    u8 v[33] = {0};
    dtlst_to_finished(v13);
    dtlst_fin(1);
    CHECK(dtlst_ended(DTLS_FAILED, 51));
    for (usz n = 0; n < 33; n++) {
      if (n != (v13 ? 32 : 12)) {
        dtlst_to_finished(v13);
        dtlst_msg(20, v13 ? 2 : 1, wired_span_of(v, n));
        CHECK(dtlst_ended(DTLS_FAILED, 50));
      }
    }
  }
}

/* After a failure nothing is left: no keys, no data, no answer. CVE-2021-28681
 */
static void test_dtls_failure_is_final(void) {
  DTLSPT_BOTH(v13) {
    dtls zero;
    dtlst_to_finished(v13);
    dtlst_fin(1);
    dtlst_w.n = 0;
    bytes_memset(&zero, 0, sizeof zero);
    zero.state = DTLS_FAILED;
    CHECK(bytes_span_eq(
        wired_span_of((u8*)&dtlst_s, sizeof zero),
        wired_span_of((u8*)&zero, sizeof zero)));
    CHECK(!dtlst_app_arrives("x") && dtlst_w.apps == 0);
    dtlst_c.seq = 0;
    dtlst_hello();
    dtls_tick(&dtlst_s, dtlst_now + 100000, &dtlst_io);
    dtls_close(&dtlst_s, &dtlst_io);
    CHECK(!dtls_send(&dtlst_s, dtlspt_str("x"), &dtlst_io));
    CHECK(dtlst_w.n == 0 && dtls_state(&dtlst_s) == DTLS_FAILED);
  }
}

/* 9147-035, 6347-019: a datagram twice counts once */
static void test_dtls_replayed_data(void) {
  DTLSPT_BOTH(v13) {
    u8  dg[64];
    u64 seq;
    usz n;
    dtlst_connect(v13);
    n = dtlsrec_write(
        &dtlst_c.rec, dtlst_c.tx, 23, dtlspt_str("one"), dg, &seq);
    dtlst_put_dg(dg, n);
    dtlst_put_dg(dg, n);
    CHECK(dtlst_w.apps == 1 && dtlst_app_arrives("two"));
  }
}

/* CVE-2019-20786, CVE-2014-8176: data in the clear at every state, and
 * protected data before the client's Finished */
static void test_dtls_data_before_up(void) {
  void (*const to[3])(int) = {
      dtlst_to_flight, dtlst_to_verify, dtlst_to_finished};
  DTLSPT_BOTH(v13) {
    for (usz i = 0; i < 3; i++) {
      to[i](v13);
      dtlst_put_rec(23, 0, dtlspt_str("evil"));
      if (v13) {
        dtlst_put_rec(23, 2, dtlspt_str("early"));
      }
    }
    if (!v13) {
      dtlst_put_rec(23, 1, dtlspt_str("early"));
    }
    dtlst_fin(0);
    dtlst_put_rec(23, 0, dtlspt_str("evil"));
    dtlst_put_rec(23, dtlst_c.tx, wired_span_of(0, 0));
    if (v13) {
      dtlst_put_rec(23, 2, dtlspt_str("old epoch"));
    }
    CHECK(dtlst_w.apps == 0 && dtls_state(&dtlst_s) == DTLS_UP);
    CHECK(dtlst_app_arrives("fine"));
  }
}

/* RFC 9147 5.8.1: a record under the client's application keys (epoch 3)
 * that overtakes its Finished is dropped; the same number is good later. */
static void test_dtls13_data_before_finished(void) {
  dtlsrec was;
  dtlst_to_finished(1);
  was = dtlst_c.rec;
  dtlsrec_key13(dtlst_c.rec.tx, dtlst_c.c_ap, 3);
  dtlst_put_rec(23, 3, dtlspt_str("early"));
  CHECK(dtlst_w.apps == 0 && dtls_state(&dtlst_s) != DTLS_UP);
  dtlst_c.rec = was;
  dtlst_fin(0);
  CHECK(dtlst_w.apps == 0 && dtls_state(&dtlst_s) == DTLS_UP);
  CHECK(dtlst_app_arrives("fine"));
}

/* Anything in the clear after the keys: no effect, no answer. 9147-101 */
static void test_dtls_plaintext_after_up(void) {
  static const u8 types[5] = {20, 21, 22, 26, 23};
  DTLSPT_BOTH(v13) {
    dtlst_connect(v13);
    for (usz i = 0; i < 5; i++) {
      dtlst_put_rec(types[i], 0, dtlspt_str("\x02\x28"));
    }
    {
      static u8 m[16];
      dtlst_put_rec(
          22, 0, wired_span_of(m, dtlst_frag(m, 20, 9, dtlspt_str("a"), 0, 1)));
    }
    CHECK(dtlst_w.n == 0 && dtlst_app_arrives("alive"));
  }
}

/* CVE-2026-55950, rtpengine ES2023-03: a ClientHello in someone else's name
 * during the handshake or after it */
static void test_dtls_injected_client_hello(void) {
  DTLSPT_BOTH(v13) {
    for (u32 seq = 0; seq < 7; seq++) {
      static u8       m[2048];
      dtlst_hello_opt o;
      usz             n;
      dtlst_to_verify(v13);
      o       = dtlst_opt();
      o.sid_n = 9;
      n       = dtlst_frag(
          m, 1, seq, dtlst_hello_body(&o), 0, dtlst_hello_body(&o).n);
      dtlst_put_rec(22, 0, wired_span_of(m, n));
      CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
      dtlst_verify(dtlsfx_cli_priv, 0x0403);
      dtlst_ccs();
      dtlst_fin(0);
      CHECK(dtls_state(&dtlst_s) == DTLS_UP);
      dtlst_w.n = 0;
      dtlst_put_rec(22, 0, wired_span_of(m, n));
      CHECK(dtlst_w.n == 0 && dtlst_app_arrives("alive"));
    }
  }
}

/* RFC 9846 6, 5246-015, -017: clear alerts end nothing once 1.3 is chosen
 * or 1.2 is up; protected fatal ones and close_notify do */
static void test_dtls_alerts(void) {
  DTLSPT_BOTH(v13) {
    dtlst_connect(v13);
    dtlst_put_rec(21, 0, dtlspt_str("\x02\x28"));
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
    dtlst_put_rec(21, dtlst_c.tx, dtlspt_str("\x01\x5a")); /* user_canceled */
    dtlst_put_rec(21, dtlst_c.tx, dtlspt_str("\x02"));
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
    dtlst_put_rec(21, dtlst_c.tx, dtlspt_str("\x02\x28"));
    CHECK(dtls_state(&dtlst_s) == DTLS_FAILED && dtlst_w.n == 0);
    dtlst_connect(v13);
    dtlst_put_rec(21, dtlst_c.tx, wired_span_of((const u8*)"\x01\0", 2));
    CHECK(dtlst_ended(DTLS_CLOSED, 0));
  }
  dtlst_to_flight(1);
  dtlst_put_rec(21, 0, dtlspt_str("\x02\x28"));
  CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
  dtlst_to_flight(0);
  dtlst_put_rec(21, 0, dtlspt_str("\x02\x28"));
  CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
}

static void test_dtls_close(void) {
  DTLSPT_BOTH(v13) {
    dtls_srtp s;
    dtlst_connect(v13);
    dtls_close(&dtlst_s, &dtlst_io);
    CHECK(dtlst_ended(DTLS_CLOSED, 0) && dtlst_c.alert_level == 1);
    CHECK(!dtls_srtp_keys(&dtlst_s, &s));
    dtls_close(&dtlst_s, &dtlst_io);
    CHECK(dtlst_w.n == 0);
  }
}

static void test_dtls_send_sizes(void) {
  static u8 b[DTLS_APP_MAX + 1];
  DTLSPT_BOTH(v13) {
    dtlst_to_flight(v13);
    CHECK(!dtls_send(&dtlst_s, wired_span_of(b, 1), &dtlst_io));
    dtlst_connect(v13);
    CHECK(!dtls_send(&dtlst_s, wired_span_of(b, 0), &dtlst_io));
    CHECK(!dtls_send(&dtlst_s, wired_span_of(b, sizeof b), &dtlst_io));
    CHECK(dtls_send(&dtlst_s, wired_span_of(b, DTLS_APP_MAX), &dtlst_io));
    dtlst_read();
    CHECK(dtlst_c.app_n == DTLS_APP_MAX);
  }
}

/* CVE-2026-26014, -81020: explicit nonces of 1.2 never repeat, also in a
 * flight sent again */
static void test_dtls12_nonces_differ(void) {
  u64 seen[40];
  usz n = 0;
  dtlst_to_finished(0);
  dtlst_w.n = 0;
  dtlst_fin(0);
  {
    static u8 m[64];
    u8        v[12] = {0};
    for (int i = 0; i < 3; i++) { /* the same Finished asked for again */
      dtlst_put_rec(
          22, 1,
          wired_span_of(m, dtlst_frag(m, 20, 4, wired_span_of(v, 12), 0, 12)));
    }
  }
  for (int i = 0; i < 5; i++) {
    dtls_send(&dtlst_s, dtlspt_str("x"), &dtlst_io);
  }
  for (usz i = 0; i < dtlst_w.n; i++) {
    const u8* p  = dtlst_w.dg[i];
    usz       at = 0;
    for (; at < dtlst_w.len[i]; at += 13 + be_get_be16(p + at + 11)) {
      if (p[at + 4] == 1) {
        seen[n++] = be_get_be64(p + at + 13);
      }
    }
  }
  CHECK(n == 9);
  for (usz i = 0; i < n; i++) {
    for (usz k = 0; k < i; k++) {
      CHECK(seen[i] != seen[k]);
    }
  }
}

/* RFC 8827 6.5, 5246-046: a warning, and the connection goes on */
static void test_dtls12_renegotiation_refused(void) {
  dtlst_hello_opt o = dtlst_opt();
  static u8       m[2048];
  dtlst_connect(0);
  for (u32 seq = 0; seq < 6; seq += 5) {
    wired_span b  = dtlst_hello_body(&o);
    dtlst_c.alert = -1;
    dtlst_put_rec(22, 1, wired_span_of(m, dtlst_frag(m, 1, seq, b, 0, b.n)));
    CHECK(dtlst_ended(DTLS_UP, 100) && dtlst_c.alert_level == 1);
  }
  CHECK(dtlst_app_arrives("still here"));
}

/* Any other handshake message after the handshake */
static void test_dtls_unexpected_after_up(void) {
  DTLSPT_BOTH(v13) {
    dtlst_connect(v13);
    dtlst_msg(v13 ? 1 : 11, dtlst_c.tx, dtlspt_str("abc"));
    CHECK(dtlst_ended(DTLS_FAILED, 10));
  }
}

/* 5246-070, CVE-2026-93304: ChangeCipherSpec means nothing by itself, and a
 * Finished in the clear is not one */
static void test_dtls12_clear_finished(void) {
  static u8 m[64];
  u8        v[32];
  usz       n;
  dtlst_to_flight(0);
  dtlst_ccs(); /* before any key exists */
  dtlst_cert_cli();
  dtlst_kex();
  dtlst_ccs();
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  n = dtlst_fin_data(v, 0);
  dtlst_put_rec(
      22, 0,
      wired_span_of(
          m, dtlst_frag(m, 20, dtlst_c.seq, wired_span_of(v, n), 0, n)));
  CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
  dtlst_fin(0);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
}

/* GHSA-2mjx-qc3c-rqvc, 9147-101: the 1.3 client's messages in the clear */
static void test_dtls13_clear_flight_ignored(void) {
  static u8  m[1024];
  wired_span c = {dtlsfx_bad_cert, sizeof dtlsfx_bad_cert};
  dtlst_to_flight(1);
  dtlst_put_rec(22, 0, wired_span_of(m, dtlst_frag(m, 11, 1, c, 0, c.n)));
  dtlst_put_rec(22, 0, wired_span_of(m, dtlst_frag(m, 20, 1, c, 0, 32)));
  dtlst_cert_cli();
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_fin(0);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
}

/* A conflict under protection is the client's own fault: 9147-076 */
static void test_dtls13_conflicting_fragments(void) {
  static u8  m[1024];
  wired_span c = {dtlsfx_cli_cert, sizeof dtlsfx_cli_cert};
  dtlst_to_flight(1);
  dtlst_put_rec(22, 2, wired_span_of(m, dtlst_frag(m, 11, 1, c, 0, 50)));
  c.n--;
  dtlst_put_rec(22, 2, wired_span_of(m, dtlst_frag(m, 11, 1, c, 50, 50)));
  CHECK(dtlst_ended(DTLS_FAILED, 47));
}

/* 6347-046, -049: the client's last flight again: ours again, and no timer */
static void test_dtls12_last_flight_on_request(void) {
  static u8 m[64];
  u8        v[12] = {0};
  dtlst_connect(0);
  dtls_tick(&dtlst_s, dtlst_now + 100000, &dtlst_io);
  CHECK(dtlst_w.n == 0);
  dtlst_c.fin_ok = dtlst_c.ccs = 0;
  dtlst_put_rec(
      22, 1,
      wired_span_of(m, dtlst_frag(m, 20, 4, wired_span_of(v, 12), 0, 12)));
  CHECK(dtlst_w.n == 1);
  dtlst_read();
  CHECK(dtlst_c.ccs == 1 && dtls_state(&dtlst_s) == DTLS_UP);
}

/* 9147-050: the limit of three times ends with a proof, not before: in 1.2
 * the signature over our random, in 1.3 any protected record */
static void test_dtls_validation(void) {
  dtlst_to_verify(0);
  CHECK(!dtlst_s.validated);
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  CHECK(dtlst_s.validated);
  dtlst_to_flight(1);
  CHECK(!dtlst_s.validated);
  dtlst_cert_cli();
  CHECK(dtlst_s.validated);
}

/* The flight is lost; the timer repeats it, and the client can go on. */
static void test_dtls_lost_first_flight(void) {
  DTLSPT_BOTH(v13) {
    dtlst_start(v13);
    dtlst_s.credit = 100000;
    dtlst_hello();
    dtlst_w.n = 0;
    dtlst_now += 400;
    dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
    dtlst_read();
    dtlst_cert_cli();
    if (!v13) {
      dtlst_kex();
    }
    dtlst_verify(dtlsfx_cli_priv, 0x0403);
    dtlst_ccs();
    dtlst_fin(0);
    dtlst_read();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP);
    CHECK(v13 || dtlst_c.fin_ok);
  }
}

/* The handshake messages of a flight, by message_seq and offset. */
typedef struct {
  u8  b[8][2048];
  u8  has[8][2048];
  usz n;
} dtlspt_flight;

static void dtlspt_collect(dtlst_wire* w, dtlspt_flight* f) {
  dtlsrec     rec = dtlst_c.rec;
  dtlsrec_rec r;
  for (usz i = 0; i < 2; i++) {
    rec.rx[i].win = (dtlsrec_win){0};
  }
  bytes_memset(f, 0, sizeof *f);
  for (usz i = 0; i < w->n; i++) {
    usz at = 0;
    int rc;
    while ((rc = dtlsrec_read(
                &rec, wired_mspan_of(w->dg[i], w->len[i]), &at, &r)) !=
           DTLSREC_STOP) {
      dtlsmsg_frag g   = {0};
      usz          pos = 0;
      while (rc == DTLSREC_GOT && r.type == 22 &&
             dtlsmsg_take(r.body, &pos, &g)) {
        CHECK(g.seq < 8 && g.off + g.flen <= 2048);
        bytes_memcpy(f->b[g.seq] + g.off, g.p, g.flen);
        bytes_memset(f->has[g.seq] + g.off, 1, g.flen);
        f->n += g.flen;
      }
    }
  }
}

/* RFC 9147 5.5: a flight sent again has the same messages, octet for
 * octet: the random, the key share and the signature are not made anew. */
static void test_dtls_resent_flight_is_the_same(void) {
  static dtlst_wire    one, two;
  static dtlspt_flight a, b;
  DTLSPT_BOTH(v13) {
    dtlst_start(v13);
    dtlst_s.credit = 100000;
    dtlst_hello();
    one       = dtlst_w;
    dtlst_w.n = 0;
    dtlst_now += 400;
    dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
    two = dtlst_w;
    dtlst_read();
    dtlspt_collect(&one, &a);
    dtlspt_collect(&two, &b);
    CHECK(a.n == b.n && a.n > 400);
    CHECK(bytes_span_eq(
        wired_span_of(a.b[0], sizeof a.b), wired_span_of(b.b[0], sizeof b.b)));
    CHECK(bytes_span_eq(
        wired_span_of(a.has[0], sizeof a.has),
        wired_span_of(b.has[0], sizeof b.has)));
  }
}

static void dtlspt_ack(u64 epoch, const dtlsack* a) {
  u8 b[DTLSACK_LEN];
  dtlst_put_rec(26, epoch, wired_span_of(b, dtlsack_write(a, b)));
}

/* 9147-081, -114, -115: what an ACK names is not sent again, the rest at
 * once; with all of it named the timer stops */
static void test_dtls13_partial_ack(void) {
  dtlsack a = {0};
  dtlst_to_flight(1);
  dtlst_w.bytes = 0;
  dtlsack_add(&a, (dtlsack_rn){2, 0});
  dtlspt_ack(2, &a);
  CHECK(dtlst_w.bytes > 0 && dtlst_w.bytes < 1200);
  dtlst_w.bytes = 0;
  for (u64 i = 1; i < 5; i++) {
    dtlsack_add(&a, (dtlsack_rn){2, i});
  }
  dtlsack_add(&a, (dtlsack_rn){0, 0});
  dtlspt_ack(2, &a);
  dtls_tick(&dtlst_s, dtlst_now + 300000, &dtlst_io);
  CHECK(dtlst_w.bytes == 0 && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
}

/* 9147-117: the first message of the client's answer acknowledges our
 * flight */
static void test_dtls13_answer_stops_the_timer(void) {
  dtlst_to_flight(1);
  dtlst_s.credit = 100000;
  dtlst_cert_cli();
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  CHECK(dtlst_w.n == 0);
  dtlst_s.ack.at = 0; /* leaves only the flight's timer */
  for (int i = 0; i < 300; i++) {
    dtls_tick(&dtlst_s, dtlst_now += 1000, &dtlst_io);
  }
  CHECK(dtlst_w.n == 0 && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
}

/* 9147-122, -124: no epoch past 2^48-1 of our own */
static void test_dtls13_last_epoch(void) {
  dtlst_connect(1);
  dtlst_s.tx_epoch = ((u64)1 << 48) - 1;
  dtlst_msg(24, 3, wired_span_of((const u8*)"\1", 1));
  CHECK(dtls_state(&dtlst_s) == DTLS_UP && !dtlst_s.update);
}

/* 9147-113: an empty ACK asks for the whole flight */
static void test_dtls13_empty_ack(void) {
  dtlsack a = {0};
  u64     one;
  dtlst_start(1);
  dtlst_hello();
  one = dtlst_w.bytes;
  dtlst_read();
  dtlst_w.bytes = 0;
  dtlspt_ack(2, &a);
  CHECK(dtlst_w.bytes >= one);
}

/* KeyUpdate of the client (9147-118, -120, -121): acknowledged in the old
 * sending epoch, and its data read in the new and the old epoch */
static void dtlspt_client_update(u8 request) {
  dtlst_msg(24, dtlst_c.tx, wired_span_of(&request, 1));
  {
    u8 next[32];
    dtlskdf_label(
        dtlst_c.c_ap, "traffic upd", wired_span_of(0, 0),
        wired_mspan_of(next, 32));
    bytes_memcpy(dtlst_c.c_ap, next, 32);
  }
  dtlsrec_key13(dtlst_c.rec.tx, dtlst_c.c_ap, ++dtlst_c.tx);
}

/* In the clear, an ACK of every record of a flight, KeyUpdate included: it
 * proves nothing, so the flight stays due and the sending epoch the same. */
static void dtlspt_clear_ack_of_all(void) {
  dtlsack a = {.rn = {{0, 0}}, .n = 1};
  u64     had;
  for (u64 i = 0; i < 8; i++) {
    dtlsack_add(&a, (dtlsack_rn){2, i});
  }
  dtlst_to_flight(1);
  dtlst_s.credit = 100000;
  dtlspt_ack(0, &a);
  had = dtlst_w.bytes;
  dtls_tick(&dtlst_s, dtlst_now + 5000, &dtlst_io);
  CHECK(dtlst_w.bytes > had);
  dtlst_connect(1);
  dtlspt_client_update(1);
  a = (dtlsack){0};
  for (u64 i = 0; i < 8; i++) {
    dtlsack_add(&a, (dtlsack_rn){3, i});
  }
  dtlspt_ack(0, &a);
  CHECK(dtlst_s.tx_epoch == 3 && dtlst_s.update);
  dtlspt_ack(dtlst_c.tx, &a); /* the same, protected */
  CHECK(dtlst_s.tx_epoch == 4);
}

/* RFC 9147 7.1: a client that missed the ServerHello can only ACK in the clear;
 * that asks for the flight again, until the client has used its keys */
static void test_dtls13_clear_ack(void) {
  dtlsack a = {.n = 1, .rn = {{0, 0}}};
  dtlst_to_flight(1);
  dtlspt_ack(0, &a);
  CHECK(dtlst_w.n > 0);
  dtlst_to_flight(1);
  dtlspt_ack(2, &a);
  dtlst_w.n = 0;
  dtlspt_ack(0, &a);
  CHECK(dtlst_w.n == 0);
  dtlspt_clear_ack_of_all();
}

/* 9147-084, -105: the client's Finished again after the handshake is
 * acknowledged again, in epoch 3 */
static void test_dtls13_late_finished_is_acked(void) {
  static u8 m[64];
  u8        v[32] = {0};
  dtlst_connect(1);
  dtlst_put_rec(
      22, 2,
      wired_span_of(m, dtlst_frag(m, 20, 3, wired_span_of(v, 32), 0, 32)));
  dtlst_read();
  CHECK(dtlst_c.acks == 2 && dtlst_c.ack_epoch == 3);
  CHECK(dtlst_c.ack_n == 18 && dtls_state(&dtlst_s) == DTLS_UP);
}

/* 9147-103, -112: no ACK for a message that was not kept, nor for data */
static void test_dtls13_no_ack_for_unkept(void) {
  static u8 m[64];
  dtlst_to_flight(1);
  dtlst_put_rec(
      22, 2, wired_span_of(m, dtlst_frag(m, 20, 90, dtlspt_str("ab"), 0, 2)));
  dtlst_put_rec(23, 2, dtlspt_str("data"));
  dtls_tick(&dtlst_s, dtlst_now + 200, &dtlst_io);
  dtlst_read();
  CHECK(dtlst_c.acks == 0 && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
}

/* 9147-041: garbage neither stops nor restarts the timer */
static void test_dtls_garbage_keeps_the_timer(void) {
  DTLSPT_BOTH(v13) {
    static const u8 junk[40] = {0x2e, 1, 2, 0, 35};
    dtlst_start(v13);
    dtlst_s.credit = 100000;
    dtlst_hello();
    dtlst_w.n = 0;
    dtlst_now += 399;
    dtlst_put_dg(junk, sizeof junk);
    dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
    CHECK(dtlst_w.n == 0);
    dtls_tick(&dtlst_s, dtlst_now + 1, &dtlst_io);
    CHECK(dtlst_w.n > 0);
  }
}

/* CVE-2026-6679: a list that says it is longer, no list, half an entry */
static void test_dtls13_malformed_ack(void) {
  static const char bad[] = "\xff\xf0\0\0\0\0\0\0\0\2\0\0\0\0\0\0\0\0";
  dtlst_to_flight(1);
  for (usz n = 0; n <= 18; n++) {
    dtlst_put_rec(26, 2, wired_span_of((const u8*)bad, n));
  }
  CHECK(dtlst_w.n == 0);
  dtlst_cert_cli();
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_fin(0);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP);
}

/* 9147-109: a gap is acknowledged at once, the rest after a quarter RTO */
static void test_dtls13_acks_a_gap(void) {
  static u8  m[1024];
  wired_span c = {dtlsfx_cli_cert, sizeof dtlsfx_cli_cert};
  dtlst_to_flight(1);
  dtlst_put_rec(22, 2, wired_span_of(m, dtlst_frag(m, 11, 1, c, 0, 50)));
  CHECK(dtlst_w.n == 0);
  dtls_tick(&dtlst_s, dtlst_now + 99, &dtlst_io);
  CHECK(dtlst_w.n == 0);
  dtls_tick(&dtlst_s, dtlst_now + 100, &dtlst_io);
  dtlst_read();
  CHECK(dtlst_c.acks == 1 && dtlst_c.ack_epoch == 2 && dtlst_c.ack_n == 18);
  dtlst_put_rec(22, 2, wired_span_of(m, dtlst_frag(m, 11, 1, c, 100, 50)));
  dtlst_read();
  CHECK(dtlst_c.acks == 2 && dtlst_c.ack_n == 34);
}

/* 9147-109: a quarter RTO after the first record that waits for its ACK,
 * however many follow it */
static void test_dtls13_ack_delay_from_the_first(void) {
  static u8  m[1024];
  wired_span c = {dtlsfx_cli_cert, sizeof dtlsfx_cli_cert};
  dtlst_to_flight(1);
  for (u32 i = 0; i < 4; i++) {
    dtlst_put_rec(22, 2, wired_span_of(m, dtlst_frag(m, 11, 1, c, i * 50, 50)));
    dtlst_now += 25;
    CHECK(dtlst_w.n == 0);
  }
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  dtlst_read();
  CHECK(dtlst_c.acks == 1 && dtlst_c.ack_n == 2 + 4 * 16);
}

static void test_dtls13_client_key_update(void) {
  dtlst_connect(1);
  for (int i = 0; i < 5; i++) {
    int had = dtlst_c.acks;
    dtlspt_client_update(0);
    dtlst_read();
    CHECK(dtlst_c.acks == had + 1 && dtlst_c.ack_epoch == 3);
    CHECK(dtlst_app_arrives("new keys"));
    dtlst_c.tx--;
    CHECK(dtlst_app_arrives("under way"));
    dtlst_c.tx++;
  }
  CHECK(dtlst_s.rx_epoch == 8 && dtlst_s.tx_epoch == 3);
}

/* update_requested: the server updates too, and switches on the ACK only */
static void test_dtls13_requested_key_update(void) {
  dtlsack a = {0};
  u8      next[32];
  dtlst_connect(1);
  dtlst_c.types_n = 0;
  dtlspt_client_update(1);
  dtlst_read();
  CHECK(dtlst_c.types_n == 1 && dtlst_c.types[0] == 24);
  CHECK(dtlst_s.tx_epoch == 3);
  dtlspt_ack(dtlst_c.tx, &(dtlsack){.n = 1, .rn = {{3, 999}}});
  CHECK(dtlst_s.tx_epoch == 3);
  for (u64 i = 0; i < 4; i++) {
    dtlsack_add(&a, (dtlsack_rn){3, i});
  }
  dtlspt_ack(dtlst_c.tx, &a);
  CHECK(dtlst_s.tx_epoch == 4);
  dtlskdf_label(
      dtlst_c.s_ap, "traffic upd", wired_span_of(0, 0),
      wired_mspan_of(next, 32));
  dtlsrec_key13(dtlst_c.rec.rx, next, 4);
  dtls_send(&dtlst_s, dtlspt_str("four"), &dtlst_io);
  dtlst_read();
  CHECK(bytes_span_eq(
      wired_span_of(dtlst_c.app, dtlst_c.app_n), dtlspt_str("four")));
}

static void test_dtls13_malformed_key_update(void) {
  dtlst_connect(1);
  dtlst_msg(24, 3, wired_span_of((const u8*)"\2", 1));
  CHECK(dtlst_ended(DTLS_FAILED, 47));
  dtlst_connect(1);
  dtlst_msg(24, 3, wired_span_of(0, 0));
  CHECK(dtlst_ended(DTLS_FAILED, 50));
  dtlst_connect(1);
  dtlst_msg(24, 3, wired_span_of((const u8*)"\0\0", 2));
  CHECK(dtlst_ended(DTLS_FAILED, 50));
}

/* RFC 9846 5.1: a key change ends the record. What follows the Finished or
 * a KeyUpdate under the old keys is not taken as if it came under the new. */
static void test_dtls13_message_behind_a_key_change(void) {
  static const u8 no = 0;
  u8              b[2 * (12 + 1)];
  dtlst_connect(1);
  for (u32 i = 0; i < 2; i++) {
    dtlst_frag(b + 13 * i, 24, dtlst_c.seq + i, wired_span_of(&no, 1), 0, 1);
  }
  dtlst_put_rec(22, 3, wired_span_of(b, sizeof b));
  CHECK(dtlst_ended(DTLS_FAILED, 10));
}

/* 9147-042, -119, RFC 9846 5.5: an update after 2^24 records of our own */
static void test_dtls13_own_key_update(void) {
  dtlst_connect(1);
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  CHECK(dtlst_w.n == 0);
  dtlst_s.rec.tx[1].seq = ((u64)1 << 24) + 1;
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  CHECK(dtlst_w.n == 1 && dtlst_s.update);
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  CHECK(dtlst_w.n == 1);
}

/* 9147-044: too many forgeries under one key */
static void test_dtls_worn_key_ends_it(void) {
  dtlst_connect(1);
  dtlst_s.rec.rx[1].bad = DTLSREC_BAD_MAX + 1;
  dtlst_app_arrives("x");
  CHECK(dtlst_ended(DTLS_FAILED, 20));
}

/* RFC 8422 5.11 and the length of the client's key */
static void test_dtls12_bad_client_key(void) {
  u8 b[34] = {32};
  for (usz n = 0; n < 35; n++) {
    dtlst_to_flight(0);
    dtlst_cert_cli();
    dtlst_msg(16, 0, wired_span_of(b, n < 34 ? n : 34));
    CHECK(dtlst_ended(DTLS_FAILED, n == 33 ? 47 : 50));
  }
}

/* The client's flight one byte per fragment, last message first */
static void test_dtls_tiny_fragments_reversed(void) {
  static u8  m[64];
  wired_span c = {dtlsfx_cli_cert, sizeof dtlsfx_cli_cert};
  DTLSPT_BOTH(v13) {
    static u8  b[1024];
    wired_obuf o = obuf_of(b, sizeof b);
    dtlst_to_flight(v13);
    if (v13) {
      dtls_put8(&o, 0);
    }
    dtls_put24(&o, (u32)c.n + 3 + 2 * (u32)v13);
    dtls_put24(&o, (u32)c.n);
    dtls_put(&o, c.p, c.n);
    o.len += 2 * (usz)v13;
    for (usz i = o.len; i-- > 0;) {
      CHECK(dtlst_s.step == 0);
      dtlst_put_rec(
          22, v13 ? 2 : 0,
          wired_span_of(
              m, dtlst_frag(m, 11, 1, wired_span_of(b, o.len), i, 1)));
    }
    CHECK(dtlst_s.step == 1 && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
  }
}

/* CVE-2026-135393: a repeated CertificateVerify costs no second check */
static void test_dtls_repeats_are_cheap(void) {
  DTLSPT_BOTH(v13) {
    usz step;
    dtlst_to_verify(v13);
    dtlst_verify(dtlsfx_cli_priv, 0x0403);
    step = dtlst_s.step;
    dtlst_c.seq--;
    dtlst_verify(dtlsfx_bad_priv, 0x0403); /* would fail if looked at */
    CHECK(dtlst_s.step == step && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
  }
}

/* ---- callbacks that close ---- */

static struct {
  int from;  /* datagrams before the first after which it closes */
  int n;     /* datagrams so far */
  int depth; /* calls of send within each other */
} dtlspt_cl;

/* A send that closes from then on, always. */
static void          dtlspt_send_closes(void* ctx, wired_span dg);
static const dtls_io dtlspt_cl_io = {
    &dtlst_w, dtlspt_send_closes, dtlst_on_data};

static void dtlspt_send_closes(void* ctx, wired_span dg) {
  dtlst_on_send(ctx, dg);
  CHECK(++dtlspt_cl.depth <= 2);
  if (dtlspt_cl.n++ >= dtlspt_cl.from && dtlspt_cl.depth < 9) {
    dtls_close(&dtlst_s, &dtlspt_cl_io);
  }
  dtlspt_cl.depth--;
}

static void dtlspt_cl_feed(const u8* p, usz n) {
  static u8 b[4096];
  bytes_memcpy(b, p, n);
  dtls_on_dgram(&dtlst_s, dtlst_now, wired_mspan_of(b, n), &dtlspt_cl_io);
}

static void dtlspt_cl_start(int v13, int from) {
  dtls_cfg        c = dtlst_cfg;
  static dtlsck   ck;
  static const u8 addr[1] = {7};
  dtlst_start(v13);
  c.skip_cookie = 0;
  c.cookies     = &ck;
  c.addr        = wired_span_of(addr, 1);
  dtls_init(&dtlst_s, &c);
  dtlspt_cl.from  = from;
  dtlspt_cl.n     = 0;
  dtlspt_cl.depth = 0;
}

static void dtlspt_cl_cookie(void) {
  dtlst_hello_opt o = dtlst_opt();
  o.cookie          = wired_span_of(dtlst_c.cookie, dtlst_c.cookie_n);
  dtlst_hello_with(o);
}

/* The ClientHello again: its flight again. */
static void dtlspt_cl_repeat(void) {
  sha256_ctx th   = dtlst_c.th;
  u32        next = dtlst_c.seq--;
  dtlspt_cl_cookie();
  dtlst_c.th  = th;
  dtlst_c.seq = next;
}

static void dtlspt_cl_answer(void) {
  dtlst_cert_cli();
  if (!dtlst_c.v13) {
    dtlst_kex();
  }
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_ccs();
  dtlst_fin(0);
}

static void dtlspt_cl_data(void) {
  dtls_send(&dtlst_s, dtlspt_str("data"), &dtlspt_cl_io);
}

/* 1.3: update_requested, so an ACK and a KeyUpdate; 1.2: renegotiation. */
static void dtlspt_cl_update(void) {
  if (dtlst_c.v13) {
    dtlspt_client_update(1);
  } else {
    dtlst_msg(1, 1, dtlspt_str("abc"));
  }
}

static void dtlspt_cl_timer(void) {
  dtls_tick(&dtlst_s, dtlst_now += 60000, &dtlspt_cl_io);
}

static void dtlspt_cl_unexpected(void) {
  dtlst_msg(11, dtlst_c.tx, dtlspt_str("abc"));
}

/* One of each kind of output. Returns the datagrams when it came to its end
 * without a close, else 0. */
static int dtlspt_cl_run(int v13, int from) {
  static void (*const step[])(void) = {
      dtlst_hello,    dtlspt_cl_cookie, dtlspt_cl_repeat, dtlspt_cl_answer,
      dtlspt_cl_data, dtlspt_cl_update, dtlspt_cl_timer,  dtlspt_cl_unexpected};
  dtlspt_cl_start(v13, from);
  for (usz i = 0; i < 8; i++) {
    step[i]();
    if (dtlspt_cl.n > from) {
      return 0;
    }
    dtlst_read();
  }
  return dtlspt_cl.n;
}

/* dtls.h: send may call dtls_close, even each time it is called. The
 * association ends there once: with the close_notify, or with the fatal alert
 * that was on its way, and nothing after it. */
static void test_dtls_send_that_always_closes(void) {
  dtlst_to = dtlspt_cl_feed;
  DTLSPT_BOTH(v13) {
    int all = dtlspt_cl_run(v13, 1000);
    CHECK(all == (v13 ? 9 : 7) && dtlst_ended(DTLS_FAILED, 10));
    for (int k = 0; k < all; k++) {
      CHECK(dtlspt_cl_run(v13, k) == 0);
      CHECK(dtlspt_cl.n == (k < all - 1 ? k + 2 : all));
      CHECK(dtls_state(&dtlst_s) == (k < all - 1 ? DTLS_CLOSED : DTLS_FAILED));
    }
  }
  dtlst_to = 0;
}

/* Neither alert of an end finds the association still alive. */
static void test_dtls_close_within_an_end(void) {
  DTLSPT_BOTH(v13) {
    dtlst_connect(v13);
    dtlspt_cl.n = dtlspt_cl.from = dtlspt_cl.depth = 0;
    dtls_close(&dtlst_s, &dtlspt_cl_io);
    CHECK(dtlst_ended(DTLS_CLOSED, 0) && dtlspt_cl.n == 1);
    dtlst_connect(v13);
    dtlspt_cl.n = dtlspt_cl.depth = 0;
    dtlst_to                      = dtlspt_cl_feed;
    dtlst_msg(11, dtlst_c.tx, dtlspt_str("abc"));
    dtlst_to = 0;
    CHECK(dtlst_ended(DTLS_FAILED, 10) && dtlspt_cl.n == 1);
  }
}

void test_dtls_peer(void) {
  dtlst_to = 0;
  test_dtls_send_that_always_closes();
  test_dtls_close_within_an_end();
  test_dtls13_ack_delay_from_the_first();
  test_dtls_handshake_completes();
  test_dtls_srtp_cm80_keys();
  test_dtls_server_flight();
  test_dtls13_finished_is_acked();
  test_dtls_wrong_client_certificate();
  test_dtls_unusable_client_certificate();
  test_dtls_client_key_of_another_curve();
  test_dtls_malformed_certificate();
  test_dtls_no_certificate_verify();
  test_dtls_no_certificate();
  test_dtls_bad_certificate_verify();
  test_dtls_malformed_certificate_verify();
  test_dtls_bad_finished();
  test_dtls_failure_is_final();
  test_dtls_replayed_data();
  test_dtls_data_before_up();
  test_dtls13_data_before_finished();
  test_dtls_plaintext_after_up();
  test_dtls_injected_client_hello();
  test_dtls_alerts();
  test_dtls_close();
  test_dtls_send_sizes();
  test_dtls12_nonces_differ();
  test_dtls12_renegotiation_refused();
  test_dtls_unexpected_after_up();
  test_dtls12_clear_finished();
  test_dtls13_clear_flight_ignored();
  test_dtls13_conflicting_fragments();
  test_dtls12_last_flight_on_request();
  test_dtls_validation();
  test_dtls_lost_first_flight();
  test_dtls_resent_flight_is_the_same();
  test_dtls13_partial_ack();
  test_dtls13_answer_stops_the_timer();
  test_dtls13_last_epoch();
  test_dtls13_empty_ack();
  test_dtls13_clear_ack();
  test_dtls13_malformed_ack();
  test_dtls13_late_finished_is_acked();
  test_dtls13_no_ack_for_unkept();
  test_dtls_garbage_keeps_the_timer();
  test_dtls13_acks_a_gap();
  test_dtls13_client_key_update();
  test_dtls13_requested_key_update();
  test_dtls13_malformed_key_update();
  test_dtls13_message_behind_a_key_change();
  test_dtls13_own_key_update();
  test_dtls_worn_key_ends_it();
  test_dtls12_bad_client_key();
  test_dtls_tiny_fragments_reversed();
  test_dtls_repeats_are_cheap();
}
