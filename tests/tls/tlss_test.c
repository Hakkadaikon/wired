#include <stdlib.h>

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "realchain_golden.h"
#include "rfc8448_golden.h"
#include "stcpt_ch.h"
#include "test.h"
#include "tls/handshake/core/hrr/hrr_build.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"
#include "tlss_fixture.h"

/* tlss, the TLS 1.3 server over TLS records (RFC 9846 5), driven by tlsc
 * through the in-memory link of tlss_fixture.h, or by hand-built
 * ClientHellos (stcpt_ch.h) where tlsc cannot produce the shape. */

#define TLSST_NOW 20270101000000ull

static tlss              tlsst_s;
static tlsc              tlsst_c;
static u8                tlsst_c2s[2 * TLSS_RX_CAP];
static u8                tlsst_s2c[2 * TLSS_RX_CAP];
static u8                tlsst_capp[TLSC_RX_CAP];
static u8                tlsst_sapp[TLSS_RX_CAP];
static u8                tlsst_ch[2048];
static tlss_fixture_link tlsst_l;
static sdrv_init_in      tlsst_id;
static const char*       tlsst_keylog; /* tlss_cfg keylog_path of tlsst_srv */
static wired_span        tlsst_chain[2];

static const u8 tlsst_alpn_moqt[] = {9,   'm', 'o', 'q', 't',
                                     '-', '2', '2', 'q', 'x'};

/* Server tlsst_s with the realchain identity (leaf and intermediate; the
 * client trusts the root) and an empty link. */
static void tlsst_srv(const char* alpns, const char* absent) {
  u8 seed[64];
  for (usz i = 0; i < 32; i++) {
    seed[i]      = (u8)(0x10 + i);
    seed[32 + i] = (u8)(0x40 + i);
  }
  tlsst_chain[0] = wired_span_of(realchain_leaf_der, sizeof realchain_leaf_der);
  tlsst_chain[1] = wired_span_of(realchain_int_der, sizeof realchain_int_der);
  tlsst_id       = (sdrv_init_in){
      .sign_priv = realchain_leaf_priv, .chain = tlsst_chain, .chain_count = 2};
  CHECK(tlss_init_seeded(
      &tlsst_s, &(tlss_cfg){&tlsst_id, alpns, absent, tlsst_keylog}, seed));
  tlss_fixture_trust(
      wired_span_of(realchain_root_der, sizeof realchain_root_der));
  tlsst_l = (tlss_fixture_link){
      &tlsst_c,
      &tlsst_s,
      obuf_of(tlsst_c2s, sizeof tlsst_c2s),
      obuf_of(tlsst_s2c, sizeof tlsst_s2c),
      obuf_of(tlsst_capp, sizeof tlsst_capp),
      obuf_of(tlsst_sapp, sizeof tlsst_sapp),
      0};
}

/* Client tlsst_c offering alpn, its ClientHello in c2s. The x25519 key is
 * the stcpt_ch.h one (1, 2, ..., 32), so a hand-built ClientHello can
 * stand in for tlsc's. */
static void tlsst_cli(wired_span alpn) {
  u8 seed[64];
  for (usz i = 0; i < 32; i++) {
    seed[i]      = (u8)i;
    seed[32 + i] = (u8)(i + 1);
  }
  CHECK(tlsc_start_seeded(
      &tlsst_c,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of((const u8*)"example.com", 11),
          TLSST_NOW, alpn},
      seed, &tlsst_l.c2s));
}

static void tlsst_std(void) {
  tlsst_srv("moqt-22qx h3qx-02", 0);
  tlsst_cli(wired_span_of(tlsst_alpn_moqt, sizeof tlsst_alpn_moqt));
}

/* Put msg into c2s as one plaintext record of type, version 3.minor. */
static void tlsst_plain(u8 type, u8 minor, wired_span msg) {
  u8* r = tlsst_l.c2s.p + tlsst_l.c2s.len;
  r[0]  = type;
  r[1]  = 3;
  r[2]  = minor;
  be_put_be16(r + 3, (u16)msg.n);
  bytes_memcpy(r + 5, msg.p, msg.n);
  tlsst_l.c2s.len += 5 + msg.n;
}

/* The record types in buf; returns how many records. */
static usz tlsst_types(const u8* buf, usz n, u8* types, usz max) {
  usz k = 0;
  for (usz off = 0; off + 5 <= n && k < max; k++) {
    types[k] = buf[off];
    off += 5 + be_get_be16(buf + off + 3);
  }
  return k;
}

/* The body of the idx-th record in buf. */
static wired_span tlsst_rec(const u8* buf, usz idx) {
  usz off = 0;
  for (usz i = 0; i < idx; i++) {
    off += 5 + be_get_be16(buf + off + 3);
  }
  return wired_span_of(buf + off + 5, be_get_be16(buf + off + 3));
}

static int tlsst_eq(wired_obuf b, const char* s) {
  return bytes_span_eq(
      wired_span_of(b.p, b.len),
      wired_span_of((const u8*)s, wired_cstr_len(s)));
}

/* The plaintext fatal alert desc, alone in s2c. */
static int tlsst_plain_alert(u8 desc) {
  const u8 want[] = {21, 3, 3, 0, 2, 2, desc};
  return bytes_span_eq(
      wired_span_of(tlsst_l.s2c.p, tlsst_l.s2c.len),
      wired_span_of(want, sizeof want));
}

static void test_tlss_tlsc_handshake_loopback(void) {
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_s.state == TLSS_OPEN);
  CHECK(tlsst_c.state == TLSC_OPEN);
  CHECK(bytes_span_eq(
      tlss_alpn(&tlsst_s), wired_span_of((const u8*)"moqt-22qx", 9)));
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"hello", 5), &tlsst_l.s2c) !=
      0);
  CHECK(
      tlsc_seal(&tlsst_c, wired_span_of((const u8*)"hello", 5), &tlsst_l.c2s) !=
      0);
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.capp, "hello"));
  CHECK(tlsst_eq(tlsst_l.sapp, "hello"));
}

/* RFC 7301 3.2: the RFC 8448 3 ClientHello offers no ALPN. */
static void test_tlss_alpn_absent_alert120(void) {
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(22, 1, wired_span_of(r8448_ch, sizeof r8448_ch));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_plain_alert(120));
  CHECK(tlss_alpn(&tlsst_s).n == 0);
}

static void test_tlss_alpn_absent_http11(void) {
  u8 t[4];
  tlsst_srv("moqt-22qx", "http/1.1");
  tlsst_plain(22, 1, wired_span_of(r8448_ch, sizeof r8448_ch));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 2);
  CHECK(t[0] == 22 && t[1] == 23);
  CHECK(bytes_span_eq(
      tlss_alpn(&tlsst_s), wired_span_of((const u8*)"http/1.1", 8)));
}

/* A hand-built ClientHello (alpn moqt-22qx) with sid_len session-id
 * bytes, x25519 or (p256) only a P-256 share, and cookie (or 0). */
static wired_span tlsst_hello(
    u8 sid_len, int p256, const u8* cookie, int early) {
  stcpt_opt o = {"moqt-22qx", 0, p256, 0, cookie, early};
  return wired_span_of(tlsst_ch, stcpt_build(tlsst_ch, &o, sid_len));
}

/* RFC 9846 4.2.3: the ServerHello sh echoes the 32 session-id bytes 0xb0..
 * the hand-built ClientHello sent. */
static int tlsst_sid_echoed(wired_span sh) {
  int same = sh.p[4 + 34] == 32;
  for (usz i = 0; i < 32; i++) {
    same &= sh.p[4 + 35 + i] == (u8)(0xb0 + i);
  }
  return same;
}

/* RFC 9846 E.4: middlebox compatibility mode. */
static void test_tlss_ccs_dummy_after_sh_when_sid(void) {
  u8 t[4];
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(22, 1, tlsst_hello(32, 0, 0, 0));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 3);
  CHECK(t[0] == 22 && t[1] == 20 && t[2] == 23);
  CHECK(tlsst_rec(tlsst_l.s2c.p, 1).n == 1);
  CHECK(tlsst_rec(tlsst_l.s2c.p, 1).p[0] == 1);
  CHECK(tlsst_sid_echoed(tlsst_rec(tlsst_l.s2c.p, 0)));
}

static void test_tlss_no_ccs_without_sid(void) {
  u8 t[4];
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(22, 1, tlsst_hello(0, 0, 0, 0));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 2);
  CHECK(t[0] == 22 && t[1] == 23);
}

/* The client side of the HRR test: its transcript is message_hash(CH1) ||
 * HRR || CH2 (RFC 9846 4.1). */
static void tlsst_cli_after_hrr(
    wired_span ch1, wired_span hrr, wired_span ch2) {
  u8  h[32], mh[4 + 32];
  usz mh_n;
  wired_sha256(ch1.p, ch1.n, h);
  mh_n = hrr_message_hash(h, 32, mh, sizeof mh);
  transcript_init(&tlsst_c.tr);
  transcript_add(&tlsst_c.tr, mh, mh_n);
  transcript_add(&tlsst_c.tr, hrr.p, hrr.n);
  transcript_add(&tlsst_c.tr, ch2.p, ch2.n);
}

/* The client (its transcript holding everything before the ServerHello)
 * takes the ServerHello record at the head of s2c by hand, then the rest
 * of the handshake runs over the link. */
static void tlsst_cli_finish(void) {
  usz sh_n = 5 + tlsst_rec(tlsst_l.s2c.p, 0).n;
  CHECK(tlss_fixture_client_sh(&tlsst_c, tlsst_rec(tlsst_l.s2c.p, 0)));
  bytes_move_down(tlsst_l.s2c.p, tlsst_l.s2c.p + sh_n, tlsst_l.s2c.len - sh_n);
  tlsst_l.s2c.len -= sh_n;
  tlss_fixture_pump(&tlsst_l);
}

/* recs application_data records of 16000 bytes the server cannot open
 * (stand-ins for 0-RTT records), each taken on its own. */
static void tlsst_junk(usz recs) {
  static const u8 junk[16000];
  for (usz i = 0; i < recs; i++) {
    tlsst_plain(23, 3, wired_span_of(junk, sizeof junk));
    tlss_fixture_to_srv(&tlsst_l);
  }
}

static u8 tlsst_ch1[512];
static u8 tlsst_hrr[512];

/* RFC 9846 4.2.4: ClientHello1 with only a P-256 share (offering
 * early_data when early) -> HelloRetryRequest and one dummy CCS; junk
 * 0-RTT records; the client's CCS and ClientHello2 with x25519 ->
 * ServerHello (no second CCS) and flight; the client finishes. Returns
 * the server state. */
static int tlsst_hrr_run(int early, usz junk) {
  u8         t[4];
  wired_span ch1, hrr, ch2;
  tlsst_std();
  tlsst_l.c2s.len = 0; /* tlsc's own ClientHello is replaced */
  ch1             = tlsst_hello(32, 1, 0, early);
  bytes_memcpy(tlsst_ch1, ch1.p, ch1.n);
  ch1 = wired_span_of(tlsst_ch1, ch1.n);
  tlsst_plain(22, 1, ch1);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 2);
  CHECK(t[0] == 22 && t[1] == 20);
  hrr = tlsst_rec(tlsst_l.s2c.p, 0);
  bytes_memcpy(tlsst_hrr, hrr.p, hrr.n);
  hrr             = wired_span_of(tlsst_hrr, hrr.n);
  tlsst_l.s2c.len = 0;
  tlsst_junk(junk);
  if (tlsst_s.state != TLSS_HANDSHAKE) {
    return tlsst_s.state;
  }
  tlsst_plain(20, 3, wired_span_of((const u8*)"\x01", 1));
  ch2 = tlsst_hello(32, 0, tlsst_s.drv.hrr_cookie, 0);
  tlsst_plain(22, 3, ch2);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(tlsst_types(tlsst_l.s2c.p, tlsst_l.s2c.len, t, 4) == 2);
  CHECK(t[0] == 22 && t[1] == 23);
  tlsst_cli_after_hrr(ch1, hrr, ch2);
  tlsst_cli_finish();
  CHECK(tlsst_c.state == TLSC_OPEN);
  return tlsst_s.state;
}

static void test_tlss_hrr_then_open(void) {
  CHECK(tlsst_hrr_run(0, 0) == TLSS_OPEN);
}

/* RFC 9846 4.3.10: after a HelloRetryRequest, application_data records
 * before ClientHello2 are skipped, up to TLSS_EARLY_SKIP_MAX bytes. */
static void test_tlss_early_skipped_after_hrr(void) {
  CHECK(tlsst_hrr_run(1, 2) == TLSS_OPEN);
}

static void test_tlss_early_budget_after_hrr(void) {
  CHECK(5 * (5 + 16000) > TLSS_EARLY_SKIP_MAX);
  CHECK(tlsst_hrr_run(1, 5) == TLSS_ERR);
  CHECK(tlsst_s.alert == 10);
}

/* RFC 9846 4.3.10: early_data offered and declined (no PSK over TCP):
 * records that fail to open under the handshake key are skipped, up to
 * TLSS_EARLY_SKIP_MAX bytes; the client Finished still opens. Returns the
 * server state. */
static int tlsst_early_run(usz junk) {
  wired_span ch;
  tlsst_std();
  tlsst_l.c2s.len = 0;
  ch              = tlsst_hello(0, 0, 0, 1);
  bytes_memcpy(tlsst_ch1, ch.p, ch.n);
  tlsst_plain(22, 1, wired_span_of(tlsst_ch1, ch.n));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  tlsst_junk(junk);
  if (tlsst_s.state != TLSS_HANDSHAKE) {
    return tlsst_s.state;
  }
  transcript_init(&tlsst_c.tr);
  transcript_add(&tlsst_c.tr, tlsst_ch1, ch.n);
  tlsst_cli_finish();
  CHECK(tlsst_c.state == TLSC_OPEN);
  return tlsst_s.state;
}

static void test_tlss_early_skipped(void) {
  CHECK(tlsst_early_run(2) == TLSS_OPEN);
}

static void test_tlss_early_budget(void) {
  CHECK(tlsst_early_run(5) == TLSS_ERR);
  CHECK(tlsst_s.alert == 20);
}

/* Without an early_data offer nothing is skipped. */
static void test_tlss_no_early_no_skip(void) {
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(22, 1, tlsst_hello(0, 0, 0, 0));
  tlss_fixture_to_srv(&tlsst_l);
  tlsst_junk(1);
  CHECK(tlsst_s.state == TLSS_ERR && tlsst_s.alert == 20);
}

/* RFC 9846 5.2: the header's length is checked before the body is
 * buffered. */
static void test_tlss_ct_record_overflow_before_buffer(void) {
  static const u8 hdr[] = {23, 3, 3, 0x41, 0x01};
  tlsst_srv("moqt-22qx", 0);
  CHECK(tlss_room(&tlsst_s).n == TLSREC_HDR);
  bytes_memcpy(tlss_room(&tlsst_s).p, hdr, 5);
  CHECK(tlss_take(&tlsst_s, 5, &tlsst_l.s2c, &tlsst_l.sapp) == TLSS_ERR);
  CHECK(tlsst_s.rx_len <= TLSREC_HDR);
  CHECK(tlss_room(&tlsst_s).n == 0);
  CHECK(tlsst_plain_alert(22));
}

/* RFC 9846 5.1: a plaintext record carries at most 2^14 bytes. */
static void test_tlss_plain_record_overflow(void) {
  static const u8 hdr[] = {22, 3, 1, 0x40, 0x01};
  tlsst_srv("moqt-22qx", 0);
  bytes_memcpy(tlss_room(&tlsst_s).p, hdr, 5);
  CHECK(tlss_take(&tlsst_s, 5, &tlsst_l.s2c, &tlsst_l.sapp) == TLSS_ERR);
  CHECK(tlsst_plain_alert(22));
}

/* RFC 9846 5.2: a record that fails to authenticate is bad_record_mac,
 * sent under the server's write key. */
static void test_tlss_bad_mac_alert20(void) {
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_l.c2s.len == 58);
  tlsst_l.c2s.p[10] ^= 1;
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_s.alert == 20);
  CHECK(tlsst_l.s2c.len == 24 && tlsst_l.s2c.p[0] == 23);
}

/* RFC 9846 6.2: a ClientHello whose extensions length runs past its end
 * is decode_error. */
static void test_tlss_decode_error_on_garbage_ch(void) {
  wired_span ch = tlsst_hello(0, 0, 0, 0);
  tlsst_srv("moqt-22qx", 0);
  be_put_be16(tlsst_ch + 45, 0xffff);
  tlsst_plain(22, 1, ch);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_plain_alert(50));
}

/* RFC 9846 2: the server may send data right after its Finished. */
static void test_tlss_server_appdata_before_client_fin(void) {
  tlsst_std();
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"x", 1), &tlsst_l.s2c) == 0);
  tlss_fixture_to_srv(&tlsst_l);
  CHECK(tlsst_s.state == TLSS_HANDSHAKE);
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"x", 1), &tlsst_l.s2c) > 0);
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_s.state == TLSS_OPEN);
  CHECK(tlsst_eq(tlsst_l.capp, "x"));
}

static void test_tlss_split_records_any_boundary(void) {
  tlsst_std();
  tlsst_l.chunk = 1;
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_s.state == TLSS_OPEN);
  CHECK(tlsst_c.state == TLSC_OPEN);
}

/* RFC 9846 5.1: a handshake message may span records of one key. The
 * client Finished is opened with a copy of the server's read key and
 * resealed as two records. */
static void test_tlss_hs_message_split_across_records(void) {
  tlsrec_dir open_d, seal_d;
  u8         type, fin[36];
  wired_span body;
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlss_fixture_to_cli(&tlsst_l);
  open_d = tlsst_s.rd;
  seal_d = tlsst_s.rd;
  CHECK(tlsrec_open(
      &open_d, wired_mspan_of(tlsst_l.c2s.p, tlsst_l.c2s.len), &type, &body));
  CHECK(type == 22 && body.n == 36);
  bytes_memcpy(fin, body.p, 36);
  tlsst_l.c2s.len = 0;
  tlsrec_seal(&seal_d, 22, wired_span_of(fin, 10), &tlsst_l.c2s);
  tlsrec_seal(&seal_d, 22, wired_span_of(fin + 10, 26), &tlsst_l.c2s);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
}

/* RFC 9846 5.1: no handshake message may span a key change, so the
 * ClientHello must end its record. */
static void test_tlss_hs_message_spans_key_change(void) {
  static const u8 more[] = {20, 0, 0};
  tlsst_std();
  bytes_memcpy(tlsst_l.c2s.p + tlsst_l.c2s.len, more, 3);
  tlsst_l.c2s.len += 3;
  be_put_be16(tlsst_l.c2s.p + 3, (u16)(tlsst_l.c2s.len - 5));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_plain_alert(10));
}

/* RFC 9846 4.7.3: a KeyUpdate asking for one is answered; data still
 * flows both ways under the new keys. */
static void test_tlss_key_update_answered(void) {
  static const u8 ku[] = {24, 0, 0, 1, 1};
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  tlsrec_seal(&tlsst_c.wr, 22, wired_span_of(ku, 5), &tlsst_l.c2s);
  tlsrec_ku_next(&tlsst_c.wr, tlsst_c.c_ap);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlsst_l.s2c.len == 27);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"a", 1), &tlsst_l.s2c) != 0);
  CHECK(
      tlsc_seal(&tlsst_c, wired_span_of((const u8*)"b", 1), &tlsst_l.c2s) != 0);
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.capp, "a"));
  CHECK(tlsst_eq(tlsst_l.sapp, "b"));
}

/* RFC 9846 6.1: the client's close_notify closes only the server's read
 * side; the server still writes, then sends its own close_notify. */
static void test_tlss_close_notify_keeps_writes(void) {
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  CHECK(tlsc_close(&tlsst_c, &tlsst_l.c2s) != 0);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_CLOSED);
  CHECK(tlsst_l.s2c.len == 0);
  CHECK(tlss_room(&tlsst_s).n == 0);
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"x", 1), &tlsst_l.s2c) > 0);
  CHECK(tlss_close(&tlsst_s, &tlsst_l.s2c) == 24);
  CHECK(tlss_close(&tlsst_s, &tlsst_l.s2c) == 0);
  CHECK(
      tlss_seal(&tlsst_s, wired_span_of((const u8*)"y", 1), &tlsst_l.s2c) == 0);
  tlss_fixture_to_cli(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.capp, "x"));
  CHECK(tlsst_c.state == TLSC_CLOSED);
}

/* A record sealed by the client under its current key. */
static void tlsst_cli_seal(u8 type, const u8* p, usz n) {
  tlsrec_seal(&tlsst_c.wr, type, wired_span_of(p, n), &tlsst_l.c2s);
}

/* RFC 9846 6: an alert that is not 2 bytes is decode_error. */
static void test_tlss_alert_length_decode_error(void) {
  static const u8 bad[] = {1, 0, 0};
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  tlsst_cli_seal(21, bad, 3);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_s.alert == 50);
}

/* RFC 9846 6.1: a user_canceled after the handshake is noted; reading
 * goes on until close_notify. */
static void test_tlss_user_canceled_keeps_reading(void) {
  static const u8 uc[] = {1, 90};
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  tlsst_cli_seal(21, uc, 2);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_OPEN);
  CHECK(tlss_last_alert(&tlsst_s) == 90);
  tlsst_cli_seal(23, (const u8*)"z", 1);
  tlss_fixture_to_srv(&tlsst_l);
  CHECK(tlsst_eq(tlsst_l.sapp, "z"));
}

/* Nothing is processed once the state is final: an alert record cut
 * short by tlss_alert is not taken as whole by a later tlss_take. */
static void test_tlss_no_processing_after_final(void) {
  static const u8 rec[] = {21, 3, 3, 0, 4, 2, 40}; /* 2 of 4 body bytes */
  wired_obuf      out2;
  u8              buf[64];
  tlsst_srv("moqt-22qx", 0);
  bytes_memcpy(tlss_room(&tlsst_s).p, rec, 5);
  tlss_take(&tlsst_s, 5, &tlsst_l.s2c, &tlsst_l.sapp);
  bytes_memcpy(tlss_room(&tlsst_s).p, rec + 5, 2);
  CHECK(tlss_take(&tlsst_s, 2, &tlsst_l.s2c, &tlsst_l.sapp) == TLSS_HANDSHAKE);
  CHECK(tlss_alert(&tlsst_s, 80, &tlsst_l.s2c) == 7);
  out2 = obuf_of(buf, sizeof buf);
  CHECK(tlss_take(&tlsst_s, 0, &out2, &tlsst_l.sapp) == TLSS_ERR);
  CHECK(out2.len == 0);
  CHECK(tlss_last_alert(&tlsst_s) == 0);
}

/* RFC 9846 5.1/5.2: exactly 2^14 plaintext and 2^14 + 256 protected bytes
 * pass the header check. */
static void tlsst_hdr_room(const u8 hdr[5], usz want) {
  tlsst_srv("moqt-22qx", 0);
  bytes_memcpy(tlss_room(&tlsst_s).p, hdr, 5);
  CHECK(tlss_take(&tlsst_s, 5, &tlsst_l.s2c, &tlsst_l.sapp) == TLSS_HANDSHAKE);
  CHECK(tlss_room(&tlsst_s).n == want);
}

static void test_tlss_record_limits_exact(void) {
  static const u8 plain[] = {22, 3, 3, 0x40, 0x00};
  static const u8 prot[]  = {23, 3, 3, 0x41, 0x00};
  tlsst_hdr_room(plain, TLSREC_PLAIN_MAX);
  tlsst_hdr_room(prot, TLSREC_CT_MAX);
}

/* RFC 9846 5: an unknown content type is unexpected_message. */
static void test_tlss_unknown_content_type(void) {
  static const u8 hdr[] = {24, 3, 3, 0, 1};
  tlsst_srv("moqt-22qx", 0);
  bytes_memcpy(tlss_room(&tlsst_s).p, hdr, 5);
  CHECK(tlss_take(&tlsst_s, 5, &tlsst_l.s2c, &tlsst_l.sapp) == TLSS_ERR);
  CHECK(tlsst_plain_alert(10));
}

/* RFC 9846 5: a ChangeCipherSpec is dropped only after the first
 * ClientHello, before the client Finished, and when it is the byte 0x01;
 * otherwise it is unexpected_message. */
static void test_tlss_ccs_before_ch1(void) {
  tlsst_srv("moqt-22qx", 0);
  tlsst_plain(20, 3, wired_span_of((const u8*)"\x01", 1));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_plain_alert(10));
}

static void test_tlss_ccs_after_client_fin(void) {
  tlsst_std();
  tlss_fixture_pump(&tlsst_l);
  tlsst_plain(20, 3, wired_span_of((const u8*)"\x01", 1));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_s.alert == 10);
}

static void test_tlss_ccs_wrong_byte(void) {
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlsst_l.s2c.len = 0;
  tlsst_plain(20, 3, wired_span_of((const u8*)"\x02", 1));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_s.alert == 10);
}

/* RFC 9846 5.1: the client Finished (the keys change after it) followed
 * by part of another message in the same record is unexpected_message. */
static void test_tlss_fin_not_ending_record(void) {
  tlsrec_dir open_d, seal_d;
  u8         type, fin[38];
  wired_span body;
  tlsst_std();
  tlss_fixture_to_srv(&tlsst_l);
  tlss_fixture_to_cli(&tlsst_l);
  open_d = tlsst_s.rd;
  seal_d = tlsst_s.rd;
  CHECK(tlsrec_open(
      &open_d, wired_mspan_of(tlsst_l.c2s.p, tlsst_l.c2s.len), &type, &body));
  bytes_memcpy(fin, body.p, 36);
  fin[36]         = 24;
  fin[37]         = 0;
  tlsst_l.c2s.len = 0;
  tlsrec_seal(&seal_d, 22, wired_span_of(fin, 38), &tlsst_l.c2s);
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_ERR);
  CHECK(tlsst_s.alert == 10);
}

/* The NSS key log gets the four traffic secrets, one line each, keyed by
 * the client random. Runs only when TMPDIR is set. */
static void test_tlss_keylog_lines(void) {
  static char path[512];
  static char text[2048];
  const char* dir = getenv("TMPDIR");
  FILE*       f;
  usz         n, lines = 0;
  if (dir == 0) {
    return;
  }
  snprintf(path, sizeof path, "%s/tlss_test_keylog.txt", dir);
  remove(path);
  tlsst_keylog = path;
  tlsst_std();
  tlsst_keylog = 0;
  tlss_fixture_pump(&tlsst_l);
  f = fopen(path, "r");
  CHECK(f != 0);
  if (f == 0) {
    return;
  }
  n = fread(text, 1, sizeof text - 1, f);
  fclose(f);
  remove(path);
  for (usz i = 0; i < n; i++) {
    lines += text[i] == '\n';
  }
  CHECK(lines == 4);
  CHECK(bytes_span_eq(
      wired_span_of((const u8*)text, 32),
      wired_span_of((const u8*)"CLIENT_HANDSHAKE_TRAFFIC_SECRET ", 32)));
}

void test_tlss(void) {
  test_tlss_tlsc_handshake_loopback();
  test_tlss_alpn_absent_alert120();
  test_tlss_alpn_absent_http11();
  test_tlss_ccs_dummy_after_sh_when_sid();
  test_tlss_no_ccs_without_sid();
  test_tlss_hrr_then_open();
  test_tlss_ct_record_overflow_before_buffer();
  test_tlss_plain_record_overflow();
  test_tlss_bad_mac_alert20();
  test_tlss_decode_error_on_garbage_ch();
  test_tlss_server_appdata_before_client_fin();
  test_tlss_split_records_any_boundary();
  test_tlss_hs_message_split_across_records();
  test_tlss_hs_message_spans_key_change();
  test_tlss_key_update_answered();
  test_tlss_close_notify_keeps_writes();
  test_tlss_early_skipped_after_hrr();
  test_tlss_early_budget_after_hrr();
  test_tlss_early_skipped();
  test_tlss_early_budget();
  test_tlss_no_early_no_skip();
  test_tlss_alert_length_decode_error();
  test_tlss_user_canceled_keeps_reading();
  test_tlss_no_processing_after_final();
  test_tlss_record_limits_exact();
  test_tlss_unknown_content_type();
  test_tlss_ccs_before_ch1();
  test_tlss_ccs_after_client_fin();
  test_tlss_ccs_wrong_byte();
  test_tlss_fin_not_ending_record();
  test_tlss_keylog_lines();
}
