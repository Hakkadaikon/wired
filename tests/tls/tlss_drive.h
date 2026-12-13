#ifndef TESTS_TLS_TLSS_DRIVE_H
#define TESTS_TLS_TLSS_DRIVE_H

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "realchain_golden.h"
#include "test.h"
#include "tlss_fixture.h"

/* The tlss/tlsc pair, its link and the record helpers shared by
 * tlss_test.c and tlss_post_test.c. */

#define TLSST_NOW 20270101000000ull

static tlss              tlsst_s;
static tlsc              tlsst_c;
static u8                tlsst_c2s[2 * TLSS_RX_CAP];
static u8                tlsst_s2c[2 * TLSS_RX_CAP];
static u8                tlsst_capp[TLSC_RX_CAP];
static u8                tlsst_sapp[TLSS_RX_CAP];
static tlss_fixture_link tlsst_l;
static sdrv_init_in      tlsst_id;
static const char*       tlsst_keylog; /* tlss_cfg keylog_path of tlsst_srv */
static wired_span        tlsst_chain[2];

static const u8 tlsst_alpn_moqt[] = {9,   'm', 'o', 'q', 't',
                                     '-', '2', '2', 'q', 'x'};

/* Server tlsst_s with the realchain identity (leaf and intermediate; the
 * client trusts the root) and an empty link. */
static inline void tlsst_srv(const char* alpns, const char* absent) {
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
static inline void tlsst_cli(wired_span alpn) {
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

static inline void tlsst_std(void) {
  tlsst_srv("moqt-22qx h3qx-02", 0);
  tlsst_cli(wired_span_of(tlsst_alpn_moqt, sizeof tlsst_alpn_moqt));
}

/* Put msg into c2s as one plaintext record of type, version 3.minor. */
static inline void tlsst_plain(u8 type, u8 minor, wired_span msg) {
  u8* r = tlsst_l.c2s.p + tlsst_l.c2s.len;
  r[0]  = type;
  r[1]  = 3;
  r[2]  = minor;
  be_put_be16(r + 3, (u16)msg.n);
  bytes_memcpy(r + 5, msg.p, msg.n);
  tlsst_l.c2s.len += 5 + msg.n;
}

/* The record types in buf; returns how many records. */
static inline usz tlsst_types(const u8* buf, usz n, u8* types, usz max) {
  usz k = 0;
  for (usz off = 0; off + 5 <= n && k < max; k++) {
    types[k] = buf[off];
    off += 5 + be_get_be16(buf + off + 3);
  }
  return k;
}

/* The body of the idx-th record in buf. */
static inline wired_span tlsst_rec(const u8* buf, usz idx) {
  usz off = 0;
  for (usz i = 0; i < idx; i++) {
    off += 5 + be_get_be16(buf + off + 3);
  }
  return wired_span_of(buf + off + 5, be_get_be16(buf + off + 3));
}

static inline int tlsst_eq(wired_obuf b, const char* s) {
  return bytes_span_eq(
      wired_span_of(b.p, b.len),
      wired_span_of((const u8*)s, wired_cstr_len(s)));
}

/* The plaintext fatal alert desc, alone in s2c. */
static inline int tlsst_plain_alert(u8 desc) {
  const u8 want[] = {21, 3, 3, 0, 2, 2, desc};
  return bytes_span_eq(
      wired_span_of(tlsst_l.s2c.p, tlsst_l.s2c.len),
      wired_span_of(want, sizeof want));
}

/* 1 when the n bytes at p are all zero. */
static inline int tlsst_zero(const void* p, usz n) {
  u8 acc = 0;
  for (usz i = 0; i < n; i++) {
    acc |= ((const u8*)p)[i];
  }
  return acc == 0;
}

/* A record sealed by the client under its current key. */
static inline void tlsst_cli_seal(u8 type, const u8* p, usz n) {
  tlsrec_seal(&tlsst_c.wr, type, wired_span_of(p, n), &tlsst_l.c2s);
}

#endif
