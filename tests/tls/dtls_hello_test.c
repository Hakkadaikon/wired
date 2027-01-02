#include "common/platform/rng/rng.h"
#include "dtls_client.h"

/* The ClientHello, before anything about its sender is known. */

#define DTLSHT_BUDGET 4 /* datagrams of a flight with room to spare */

static int dtlsht_has(const u8* p, usz n, u16 type, const char* data, usz dn) {
  wired_span e;
  return dtlst_find(p, n, type, &e) &&
         bytes_span_eq(e, wired_span_of((const u8*)data, dn));
}

/* A real browser's ClientHello is answered with a 1.3 flight: its
 * ServerHello names 1.3, its suite and an X25519 share. 9147-046,
 * -067, -071, -100 */
static void dtlsht_browser(
    wired_span one, wired_span two, int first_alone_is_enough) {
  const u8* sh = dtlst_w.dg[0] + 13 + 12;
  dtlst_start(1);
  dtlst_put_dg(one.p, one.n);
  CHECK(first_alone_is_enough || dtlst_w.n == 0);
  dtlst_put_dg(two.p, two.n);
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
  CHECK(dtlst_s.srtp.profile == DTLS_SRTP_GCM128);
  CHECK(dtlst_w.n >= 1 && dtlst_w.n <= DTLSHT_BUDGET);
  CHECK(dtlst_w.dg[0][0] == 22 && dtlst_w.dg[0][13] == 2);
  CHECK(be_get_be16(sh) == 0xfefd && sh[34] == 0);
  CHECK(be_get_be16(sh + 35) == 0x1301 && sh[37] == 0);
  CHECK(dtlsht_has(sh + 40, be_get_be16(sh + 38), 43, "\xfe\xfc", 2));
  CHECK(dtlst_w.bytes <= 3 * (one.n + two.n));
  CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
}

static void test_dtls_hello_chrome(void) {
  wired_span a = {dtlsfx_chrome1, sizeof dtlsfx_chrome1};
  wired_span b = {dtlsfx_chrome2, sizeof dtlsfx_chrome2};
  dtlsht_browser(a, b, 0);
  dtlsht_browser(b, a, 0); /* 9147-073: the second part first */
}

static void test_dtls_hello_firefox(void) {
  wired_span a = {dtlsfx_firefox1, sizeof dtlsfx_firefox1};
  wired_span b = {dtlsfx_firefox2, sizeof dtlsfx_firefox2};
  dtlsht_browser(a, b, 0);
  dtlsht_browser(b, a, 0);
}

/* Any prefix of either datagram is taken or dropped, never answered. */
static void test_dtls_hello_truncated_datagrams(void) {
  for (usz n = 0; n < sizeof dtlsfx_chrome2; n++) {
    dtlst_start(1);
    dtlst_put_dg(dtlsfx_chrome1, sizeof dtlsfx_chrome1);
    dtlst_put_dg(dtlsfx_chrome2, n);
    CHECK(dtlst_w.n == 0 && dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
  }
}

/* A refused ClientHello: alert a goes out, and the real client's, sent
 * after it, is still accepted (CVE-2023-49786). */
static int dtlsht_refused(int v13, dtlst_hello_opt o, int a) {
  int ok;
  dtlst_start(v13);
  dtlst_hello_with(o);
  ok = dtlst_ended(DTLS_HANDSHAKE, a) && dtlst_s.rec.mode == DTLSREC_MODE_NONE;
  dtlst_c.seq   = 0;
  dtlst_c.alert = -1;
  dtlst_hello();
  ok &= dtlst_ended(DTLS_HANDSHAKE, -1);
  return ok && dtlst_s.rec.mode != DTLSREC_MODE_NONE;
}

static int dtlsht_suites(int v13, const char* s, usz n) {
  dtlst_hello_opt o = dtlst_opt();
  o.suites          = s;
  o.suites_n        = n;
  return dtlsht_refused(v13, o, 40);
}

static int dtlsht_without(int v13, int type, int a) {
  dtlst_hello_opt o = dtlst_opt();
  o.drop[0]         = type;
  return dtlsht_refused(v13, o, a);
}

/* ext (raw, with its header) in place of the one of the same type */
static dtlst_hello_opt dtlsht_swap(const char* ext, usz n) {
  dtlst_hello_opt o = dtlst_opt();
  o.add             = wired_span_of((const u8*)ext, n);
  o.drop[0]         = (int)be_get_be16(o.add.p);
  return o;
}

/* 9147-070, 5246-030, -031, -037, -039, RFC 9846 4.2.2, 9.2, RFC 7627 5.3
 * (7627-006) */
static void test_dtls_hello_missing_parts(void) {
  CHECK(dtlsht_suites(1, "\x13\x02\x13\x03", 4));
  CHECK(dtlsht_suites(1, "", 0));
  CHECK(dtlsht_suites(0, "\xc0\x2c\xc0\x2f\x13\x01", 6));
  CHECK(dtlsht_without(1, 51, 109));
  CHECK(dtlsht_without(1, 10, 109));
  CHECK(dtlsht_without(1, 13, 109));
  CHECK(dtlsht_without(0, 10, 40));
  CHECK(dtlsht_without(0, 13, 40));
  CHECK(dtlsht_without(0, 23, 40));
}

static u8  dtlsht_dg[4096];
static usz dtlsht_dg_n;

static void dtlsht_gather(const u8* p, usz n) {
  bytes_memcpy(dtlsht_dg + dtlsht_dg_n, p, n);
  dtlsht_dg_n += n;
}

/* A refused ClientHello ends its datagram: nine of them in one would cost
 * nine key exchanges (the share is of low order), and a good one behind it
 * is not read either. */
static void test_dtls_hello_refused_ends_datagram(void) {
  u8              share[42] = {0, 51, 0, 38, 0, 36, 0, 29, 0, 32};
  dtlst_hello_opt o         = dtlsht_swap((const char*)share, sizeof share);
  for (int good = 0; good < 2; good++) {
    dtlst_start(1);
    dtlsht_dg_n = 0;
    dtlst_to    = dtlsht_gather;
    for (int i = 0; i < 9; i++) {
      dtlst_c.seq = 0;
      dtlst_hello_with(o);
    }
    dtlst_c.seq = 0;
    if (good) {
      dtlst_hello();
    }
    dtlst_to = 0;
    dtlst_put_dg(dtlsht_dg, dtlsht_dg_n);
    CHECK(dtlst_w.n == 1 && dtlst_s.rec.mode == DTLSREC_MODE_NONE);
  }
  dtlst_c.seq = 0;
  dtlst_hello();
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
}

/* Values that are whole but not acceptable */
static void test_dtls_hello_bad_values(void) {
  dtlst_hello_opt o = dtlst_opt();
  o.cookie_n        = 1;
  CHECK(dtlsht_refused(1, o, 47)); /* 9147-069 */
  o        = dtlst_opt();
  o.comp_n = 2;
  CHECK(dtlsht_refused(1, o, 47));
  o.comp_n = 0;
  CHECK(dtlsht_refused(0, o, 47));
  o        = dtlst_opt();
  o.legacy = 0xfeff;
  CHECK(dtlsht_refused(0, o, 70)); /* DTLS 1.0: 6347-062 */
  o.legacy = 0x0303;
  CHECK(dtlsht_refused(0, o, 70));
  CHECK(dtlsht_refused(1, dtlsht_swap("\0\x2b\0\3\2\xfe\xff", 7), 70));
  CHECK(dtlsht_refused(1, dtlsht_swap("\0\x2b\0\3\3\xfe\xfc", 7), 70));
  CHECK(dtlsht_refused(0, dtlsht_swap("\0\x0b\0\2\1\1", 6), 47));
  CHECK(dtlsht_refused(0, dtlsht_swap("\0\x17\0\1\0", 5), 50));
  CHECK(dtlsht_refused(0, dtlsht_swap("\xff\1\0\2\1\0", 6), 40));
  CHECK(dtlsht_refused(1, dtlsht_swap("\0\x0d\0\4\0\2\4\1", 8), 40));
}

/* A session_id of 33 octets and an odd cipher_suites length: RFC 9147 5.3,
 * RFC 9846 4.2.2 (CVE-2026-102712, CVE-2021-42143) */
static void test_dtls_hello_vector_limits(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    dtlst_hello_opt o = dtlst_opt();
    o.sid_n           = 33;
    CHECK(dtlsht_refused(v13, o, 50));
    o          = dtlst_opt();
    o.suites   = "\x13\x01\xc0\x2b\x00";
    o.suites_n = 5;
    CHECK(dtlsht_refused(v13, o, 50));
  }
}

/* An all-zero X25519 share, a short one, one for a group that is not in
 * supported_groups, and none we can use: RFC 9846 4.3.8, 7.4.2 */
static void test_dtls_hello_bad_shares(void) {
  u8              z[4 + 2 + 4 + 32] = {0, 51, 0, 38, 0, 36, 0, 29, 0, 32};
  dtlst_hello_opt o                 = dtlsht_swap((const char*)z, sizeof z);
  CHECK(dtlsht_refused(1, o, 47));
  z[3] = 37, z[5] = 35, z[9] = 31, z[10] = 9;
  o.add.n--;
  CHECK(dtlsht_refused(1, o, 40));
  z[3] = 38, z[5] = 36, z[9] = 32, z[7] = 30; /* X448 */
  o.add.n++;
  CHECK(dtlsht_refused(1, o, 40));
  CHECK(dtlsht_refused(1, dtlsht_swap("\0\x0a\0\4\0\2\0\x17", 8), 47));
}

/* One group twice, in supported_groups and in key_share: RFC 9846 4.3.7,
 * 4.3.8 */
static void test_dtls_hello_duplicate_groups(void) {
  u8 two[4 + 2 + 2 * 36] = {0, 51, 0, 74, 0, 72, 0, 29, 0, 32, 9};
  two[6 + 36 + 1] = 29, two[6 + 36 + 3] = 32, two[6 + 36 + 4] = 9;
  CHECK(dtlsht_refused(1, dtlsht_swap((const char*)two, sizeof two), 47));
  two[6 + 36 + 1] = 23; /* the other group: nothing wrong */
  dtlst_start(1);
  dtlst_hello_with(dtlsht_swap((const char*)two, sizeof two));
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
  CHECK(dtlsht_refused(
      1, dtlsht_swap("\0\x0a\0\x08\0\6\0\x1d\0\x17\0\x1d", 12), 47));
}

/* A private key that signs nothing: an alert that the client can read, since
 * it has no keys yet, and no part of a flight (RFC 9147 5.10) */
static void test_dtls_hello_unusable_key(void) {
  static const u8 zero[32] = {0};
  for (int v13 = 0; v13 < 2; v13++) {
    dtls_cfg c = dtlst_cfg;
    c.priv     = zero;
    dtlst_start(v13);
    dtls_init(&dtlst_s, &c);
    dtlst_hello();
    CHECK(dtlst_w.n == 1 && dtlst_w.len[0] == DTLSREC_HDR + 2);
    dtlst_read();
    CHECK(dtlst_c.alert == 80 && dtlst_c.types_n == 0);
  }
}

/* A second extension of one type: RFC 9846 4.3 (CVE-2014-9424) */
static void test_dtls_hello_duplicate_extension(void) {
  dtlst_hello_opt o = dtlst_opt();
  o.add             = wired_span_of((const u8*)"\0\x0e\0\5\0\2\0\7\0", 9);
  CHECK(dtlsht_refused(1, o, 47));
  CHECK(dtlsht_refused(0, o, 47));
}

/* Put a ClientHello body, changed, into a fresh server. */
static void dtlsht_raw(const u8* body, usz n) {
  static u8 b[4096];
  dtlst_start(1);
  dtlst_put_rec(
      22, 0,
      wired_span_of(b, dtlst_frag(b, 1, 0, wired_span_of(body, n), 0, n)));
}

/* Every cut of the body: refused with an alert, without a key. Where the
 * cut falls between two fields it is no longer a 1.3 hello, and that is
 * refused as well. 5246-024, CVE-2026-102712, CVE-2021-42143 */
static void test_dtls_hello_truncated_body(void) {
  dtlst_hello_opt o = dtlst_opt();
  static u8       full[2048];
  wired_span      b;
  dtlst_start(1);
  b = dtlst_hello_body(&o);
  bytes_memcpy(full, b.p, b.n);
  for (usz n = 0; n < b.n; n++) {
    dtlsht_raw(full, n);
    dtlst_read();
    CHECK(dtlst_c.alert > 0 && dtlst_s.rec.mode == DTLSREC_MODE_NONE);
  }
  dtlsht_raw(full, b.n);
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
}

/* 5246-024: a byte after the extensions, which their length leaves out */
static void test_dtls_hello_trailing_byte(void) {
  static u8 full[2048];
  for (int v13 = 0; v13 < 2; v13++) {
    dtlst_hello_opt o = dtlst_opt();
    wired_span      b;
    dtlst_start(v13);
    b = dtlst_hello_body(&o);
    bytes_memcpy(full, b.p, b.n);
    full[b.n] = 0;
    dtlsht_raw(full, b.n);
    CHECK(dtlst_s.rec.mode == (v13 ? DTLSREC_MODE_13 : DTLSREC_MODE_12));
    dtlsht_raw(full, b.n + 1);
    CHECK(dtlst_ended(DTLS_HANDSHAKE, 50));
    CHECK(dtlst_s.rec.mode == DTLSREC_MODE_NONE);
  }
}

/* Each byte of the body set to ff, lengths among them: no crash, and an
 * alert or an answer. */
static void test_dtls_hello_every_length_field(void) {
  dtlst_hello_opt o = dtlst_opt();
  static u8       full[2048];
  wired_span      b;
  dtlst_start(1);
  b = dtlst_hello_body(&o);
  bytes_memcpy(full, b.p, b.n);
  for (usz i = 0; i < b.n; i++) {
    u8 was  = full[i];
    full[i] = 0xff;
    dtlsht_raw(full, b.n);
    full[i] = was;
    CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
    CHECK(dtlst_w.n > 0 || dtlst_s.rec.mode != DTLSREC_MODE_NONE);
  }
  full[34] = 33; /* session_id longer than 32 */
  dtlsht_raw(full, b.n);
  CHECK(dtlst_ended(DTLS_HANDSHAKE, 50));
  full[34] = 0;
  full[36] = 0, full[37] = 3; /* odd cipher_suites */
  dtlsht_raw(full, b.n);
  CHECK(dtlst_ended(DTLS_HANDSHAKE, 50));
}

/* 9147-046, -047, 5246-033: a session id is not echoed (and no ChangeCipherSpec
 * sent); unknown and GREASE extensions are ignored */
static void test_dtls_hello_session_id_and_unknowns(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    dtlst_hello_opt o = dtlst_opt();
    o.sid_n           = 32;
    dtlst_start(v13);
    dtlst_hello_with(o);
    dtlst_read(); /* checks that the echo is empty */
    CHECK(dtlst_c.sh_n > 0 && dtlst_c.ccs == 0);
  }
}

static u16 dtlsht_profile(int v13, const char* ext, usz n) {
  dtlst_start(v13);
  dtlst_s.credit = 10000;
  dtlst_hello_with(dtlsht_swap(ext, n));
  dtlst_read();
  CHECK(dtlst_c.sh_n > 0 && dtlst_c.profile == dtlst_s.srtp.profile);
  return dtlst_c.profile;
}

/* 5764-004 .. -007, -009: AEAD preferred, then CM80; neither: unanswered; an
 * MKI is never echoed (dtlst_srtp_pick checks) */
static void test_dtls_hello_srtp_profiles(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    CHECK(dtlsht_profile(v13, "\0\x0e\0\7\0\4\0\1\0\7\0", 11) == 7);
    CHECK(dtlsht_profile(v13, "\0\x0e\0\7\0\4\0\2\0\1\0", 11) == 1);
    CHECK(dtlsht_profile(v13, "\0\x0e\0\7\0\4\0\2\0\x08\0", 11) == 0);
    CHECK(dtlsht_profile(v13, "\0\x0e\0\7\0\2\0\1\2xy", 11) == 1);
  }
}

static void test_dtls_hello_srtp_malformed(void) {
  static const char* const e[6] = {
      "\0\x0e\0\0",           "\0\x0e\0\3\0\0\0",     "\0\x0e\0\4\0\1\7\0",
      "\0\x0e\0\5\0\4\0\7\0", "\0\x0e\0\5\0\2\0\7\1", "\0\x0e\0\6\0\2\0\7\0\0"};
  static const u8 n[6] = {4, 7, 8, 9, 9, 10};
  for (usz i = 0; i < 6; i++) {
    CHECK(dtlsht_refused(1, dtlsht_swap(e[i], n[i]), 50));
    CHECK(dtlsht_refused(0, dtlsht_swap(e[i], n[i]), 50));
  }
}

static int dtlsht_alpn(int v13, const char* ext, usz n, const char* want) {
  const u8*  p;
  wired_span e;
  usz        pn, wn = wired_cstr_len(want);
  dtlst_start(v13);
  dtlst_s.credit = 10000;
  dtlst_hello_with(dtlsht_swap(ext, n));
  dtlst_read();
  p  = v13 ? dtlst_c.ee + 2 : dtlst_c.sh + 40;
  pn = v13 ? dtlst_c.ee_n - 2 : dtlst_c.sh_n - 40;
  return dtlst_find(p, pn, 16, &e) && e.n == wn + 3 && e.p[1] == wn + 1 &&
         e.p[2] == wn &&
         bytes_span_eq(
             bytes_sub(e, 3, e.n), wired_span_of((const u8*)want, wn));
}

/* RFC 8833 4, RFC 7301 3.2 */
static void test_dtls_hello_alpn(void) {
  static const char both[] =
      "\0\x10\0\x12\0\x10\x08"
      "c-webrtc\x06webrtc";
  for (int v13 = 0; v13 < 2; v13++) {
    CHECK(dtlsht_alpn(v13, both, 22, "webrtc"));
    CHECK(dtlsht_alpn(
        v13,
        "\0\x10\0\x0b\0\x09\x08"
        "c-webrtc",
        15, "c-webrtc"));
    CHECK(dtlsht_refused(v13, dtlsht_swap("\0\x10\0\5\0\3\2h2", 9), 120));
    CHECK(dtlsht_refused(v13, dtlsht_swap("\0\x10\0\5\0\4\2h2", 9), 50));
    CHECK(dtlsht_refused(v13, dtlsht_swap("\0\x10\0\1\0", 5), 50));
    CHECK(dtlsht_refused(v13, dtlsht_swap("\0\x10\0\5\0\3\xffh2", 9), 120));
  }
}

/* Not a ClientHello, or nothing that makes one: silence or an alert, and
 * the server waits on. CVE-2020-24585 among them. */
static void test_dtls_hello_other_records(void) {
  static const u8 types[5] = {20, 21, 23, 24, 26};
  dtlst_start(1);
  for (usz i = 0; i < 5; i++) {
    dtlst_put_rec(types[i], 0, wired_span_of((const u8*)"\x02\x28", 2));
  }
  CHECK(dtlst_w.n == 0 && dtlst_w.apps == 0);
  dtlst_msg(16, 0, wired_span_of((const u8*)"ab", 2));
  CHECK(dtlst_ended(DTLS_HANDSHAKE, 10));
  dtlst_c.seq = 0;
  dtlst_hello();
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
}

/* CVE-2026-95690, -33846 on the whole server: a huge or a changed length */
static void test_dtls_hello_fragment_games(void) {
  static u8  b[256];
  wired_span body = {dtlsfx_srv_cert, 200};
  usz        n;
  dtlst_start(1);
  n = dtlst_frag(b, 1, 0, body, 0, 100);
  dtls_set24(b + 1, 0xffffff);
  dtlst_put_rec(22, 0, wired_span_of(b, n));
  CHECK(dtlsmsg_empty(&dtlst_s.in));
  n = dtlst_frag(b, 1, 0, body, 0, 100);
  dtlst_put_rec(22, 0, wired_span_of(b, n));
  CHECK(!dtlsmsg_empty(&dtlst_s.in));
  /* the real client's, with another length, takes its place */
  dtlst_hello();
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_13);
}

/* 5246-042: ec_point_formats may be left out, and is then not answered */
static void test_dtls_hello_no_point_formats(void) {
  dtlst_hello_opt o = dtlst_opt();
  wired_span      e;
  o.drop[0] = 11;
  dtlst_start(0);
  dtlst_hello_with(o);
  dtlst_read();
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_12);
  CHECK(!dtlst_find(dtlst_c.sh + 40, dtlst_c.sh_n - 40, 11, &e));
}

/* 9147-050: at most three times the bytes that came, by the client's count,
 * and all of that: no datagram that still fits is held back. A ClientHello of
 * each length, so that the limit falls everywhere in the flight. */
static void test_dtls_hello_amplification_limit(void) {
  static u8 pad[600] = {0xfa, 0xfa};
  for (usz k = 0; k < 2 * 592; k += 2) {
    int             v13 = k >= 592;
    dtlst_hello_opt o   = dtlst_opt();
    usz             one;
    be_put_be16(pad + 2, (u16)(k % 592));
    o.add = wired_span_of(pad, 4 + k % 592);
    dtlst_start(v13);
    dtlst_hello_with(o);
    for (int i = 0; i < 10; i++) {
      dtls_tick(&dtlst_s, dtlst_now += 60000, &dtlst_io);
    }
    CHECK(dtlst_w.bytes <= 3 * dtlst_c.sent);
    CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
    one = dtlst_w.n ? dtlst_w.len[0] : 3 * dtlst_c.sent;
    CHECK(dtlst_w.n == 9 || dtlst_w.bytes + one > 3 * dtlst_c.sent);
  }
}

/* A flight is sent nine times at most, even with credit for more, whether
 * the timer or repeated ClientHellos ask. Forged repetitions do not end the
 * handshake either. */
static void test_dtls_hello_retransmission_cap(void) {
  static u8 dg[2048];
  usz       n;
  u64       one;
  dtlst_start(1);
  dtlst_s.credit = 1000000;
  dtlst_hello();
  one = dtlst_w.bytes;
  {
    dtlst_hello_opt o = dtlst_opt();
    dtlsrec         r = {0};
    static u8       m[2048];
    wired_span      b = dtlst_hello_body(&o);
    u64             seq;
    r.seq0 = 50;
    n      = dtlsrec_write(
        &r, 0, 22, wired_span_of(m, dtlst_frag(m, 1, 0, b, 0, b.n)), dg, &seq);
  }
  for (int i = 0; i < 100; i++) {
    dtlst_put_dg(dg, n);
  }
  CHECK(dtlst_w.bytes <= 9 * one + 9 * 16 && dtlst_w.bytes >= 8 * one);
  for (int i = 0; i < 1000; i++) { /* 100 s */
    dtlst_now += 100;
    dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  }
  CHECK(dtlst_w.bytes <= 9 * one + 9 * 16);
  CHECK(dtls_state(&dtlst_s) == DTLS_HANDSHAKE);
}

/* 9147-080, -086, -087, 6347-045: 400 ms, doubled each time */
static void test_dtls_hello_timer_backoff(void) {
  u64 wait = 400;
  dtlst_start(0);
  dtlst_s.credit = 1000000;
  dtlst_hello();
  for (int i = 0; i < 8; i++) {
    usz had = dtlst_w.n = 0;
    dtls_tick(&dtlst_s, dtlst_now + wait - 1, &dtlst_io);
    CHECK(dtlst_w.n == had);
    dtlst_now += wait;
    dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
    CHECK(dtlst_w.n > 0);
    wait = wait * 2 < 60000 ? wait * 2 : 60000;
  }
  dtlst_now += wait;
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
}

/* CVE-2020-11501: no randomness, no answer. Each rng call of the accept. */
static void test_dtls_hello_rng_failure(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    for (int k = 0; k < 2; k++) {
      dtlst_start(v13);
      rng_test_fail_after(k);
      dtlst_hello();
      rng_test_fail_after(-1);
      dtlst_read();
      CHECK(dtlst_c.sh_n == 0 && dtlst_c.alert == 80);
    }
  }
}

/* Randoms and key shares are fresh each time */
static void test_dtls_hello_fresh_values(void) {
  u8 r[32], s[32];
  for (int v13 = 0; v13 < 2; v13++) {
    dtlst_to_flight(v13);
    bytes_memcpy(r, dtlst_c.srandom, 32);
    bytes_memcpy(s, dtlst_c.sshare, 32);
    dtlst_to_flight(v13);
    CHECK(ct_diff32(r, dtlst_c.srandom) && ct_diff32(s, dtlst_c.sshare));
  }
}

/* 9147-068 and RFC 9846 4.2.3: only when a 1.2 answer goes out */
static void test_dtls_hello_downgrade_sentinel(void) {
  wired_span want = wired_span_of((const u8*)"DOWNGRD\x01", 8);
  dtlst_to_flight(0);
  CHECK(bytes_span_eq(wired_span_of(dtlst_c.srandom + 24, 8), want));
  dtlst_to_flight(1);
  CHECK(!bytes_span_eq(wired_span_of(dtlst_c.srandom + 24, 8), want));
}

/* supported_versions with 1.2 only: 1.2, whatever else is there */
static void test_dtls_hello_versions_list_12(void) {
  dtlst_start(1);
  dtlst_c.v13 = 0;
  {
    dtlst_hello_opt o = dtlsht_swap("\0\x2b\0\3\2\xfe\xfd", 7);
    dtlst_hello_with(o);
  }
  CHECK(dtlst_s.rec.mode == DTLSREC_MODE_12);
}

static void test_dtls_certificate_too_long(void) {
  static u8 big[DTLS_CERT_MAX + 1];
  for (int k = 0; k < 2; k++) {
    dtlst_start(1);
    dtlst_s.cfg.cert = wired_span_of(big, k ? sizeof big : 0);
    dtlst_hello();
    CHECK(dtlst_ended(DTLS_HANDSHAKE, 80));
  }
  dtlst_start(1);
  dtlst_s.cfg.cert = wired_span_of(big, DTLS_CERT_MAX);
  dtlst_s.credit   = 10000;
  dtlst_hello();
  dtlst_read();
  CHECK(dtlst_c.types_n == 6 && dtlst_c.fin_ok);
}

void test_dtls_hello(void) {
  dtlst_to = 0;
  test_dtls_hello_chrome();
  test_dtls_hello_firefox();
  test_dtls_hello_truncated_datagrams();
  test_dtls_hello_missing_parts();
  test_dtls_hello_refused_ends_datagram();
  test_dtls_hello_bad_values();
  test_dtls_hello_vector_limits();
  test_dtls_hello_bad_shares();
  test_dtls_hello_duplicate_groups();
  test_dtls_hello_unusable_key();
  test_dtls_hello_duplicate_extension();
  test_dtls_hello_truncated_body();
  test_dtls_hello_trailing_byte();
  test_dtls_hello_every_length_field();
  test_dtls_hello_session_id_and_unknowns();
  test_dtls_hello_srtp_profiles();
  test_dtls_hello_srtp_malformed();
  test_dtls_hello_alpn();
  test_dtls_hello_other_records();
  test_dtls_hello_fragment_games();
  test_dtls_hello_no_point_formats();
  test_dtls_hello_amplification_limit();
  test_dtls_hello_retransmission_cap();
  test_dtls_hello_timer_backoff();
  test_dtls_hello_rng_failure();
  test_dtls_hello_fresh_values();
  test_dtls_hello_downgrade_sentinel();
  test_dtls_hello_versions_list_12();
  test_dtls_certificate_too_long();
}
