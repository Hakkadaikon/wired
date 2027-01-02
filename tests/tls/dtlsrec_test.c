#include "tls/dtls/dtlsrec.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Pinned records: python `cryptography` (AES-GCM, AES-ECB) from the
 * formulas of RFC 9147 4, 4.2.3 and RFC 5288 3; secret 00 01 .. 1f. */

/* r as both ends of one direction: epoch 3 of 1.3, or 1.2. */
static void dtlsrect_pair(dtlsrec* r, int mode) {
  u8 s[32];
  for (usz i = 0; i < 32; i++) {
    s[i] = (u8)i;
  }
  bytes_memset(r, 0, sizeof *r);
  r->mode = mode;
  if (mode == DTLSREC_MODE_13) {
    dtlsrec_key13(r->rx, s, 3);
    dtlsrec_key13(r->tx, s, 3);
  } else {
    dtlsrec_key12(r->rx, s, s + 16);
    dtlsrec_key12(r->tx, s, s + 16);
  }
}

static wired_span dtlsrect_str(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static int dtlsrect_eq(wired_span a, const char* s) {
  return bytes_span_eq(a, dtlsrect_str(s));
}

static const u8 dtlsrect_r13[27] = {0x2f, 0x35, 0x33, 0x00, 0x16, 0xb3, 0xea,
                                    0x09, 0xf9, 0x0b, 0x48, 0x3f, 0x02, 0xa6,
                                    0x65, 0x1f, 0x61, 0x12, 0x03, 0x77, 0xbf,
                                    0x45, 0x69, 0x74, 0xf0, 0x07, 0x66};
/* seq 1, 8-bit number, no length, three bytes of padding */
static const u8 dtlsrect_short[24] = {
    0x23, 0xa0, 0x4b, 0xa0, 0x31, 0x09, 0xbf, 0xee, 0xad, 0x4b, 0x94, 0xda,
    0x44, 0xbf, 0xc9, 0x17, 0xf0, 0x1d, 0xe4, 0x46, 0xa4, 0xaf, 0x81, 0x6e};
/* seq 0x10002 */
static const u8 dtlsrect_far[25] = {0x2f, 0xdb, 0xab, 0x00, 0x14, 0x4c, 0x4c,
                                    0xb5, 0xbe, 0x51, 0xc2, 0x6e, 0xf1, 0xef,
                                    0x0a, 0xdb, 0xef, 0x92, 0x43, 0x94, 0x99,
                                    0xc0, 0x69, 0xf7, 0xfd};
/* epoch 1, seq 5 */
static const u8 dtlsrect_r12[42] = {
    0x17, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x00, 0x1d, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xcf,
    0xd2, 0xe4, 0xe4, 0x33, 0x82, 0xbb, 0x2e, 0xa2, 0x67, 0xc0, 0x21,
    0x3e, 0x7c, 0xe1, 0x58, 0x92, 0xbb, 0x0d, 0x36, 0xad};
/* seq 6 with nonce_explicit a0 .. a7 */
static const u8 dtlsrect_r12x[42] = {
    0x17, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06,
    0x00, 0x1d, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xba,
    0x9c, 0xab, 0x33, 0xa1, 0x1f, 0x32, 0x86, 0xd2, 0x96, 0xbd, 0x6f,
    0xec, 0xf2, 0xa8, 0x91, 0x63, 0xa4, 0xda, 0xe0, 0x8d};

/* Read a copy of the n bytes at p as one datagram's first record. */
static int dtlsrect_read(
    dtlsrec* r, const u8* p, usz n, usz* at, dtlsrec_rec* out) {
  static u8 dg[2048];
  bytes_memcpy(dg, p, n);
  *at = 0;
  return dtlsrec_read(r, wired_mspan_of(dg, n), at, out);
}

/* 9147-004, -009, -022, -023, -027: header, AAD, masked number */
static void test_dtlsrec_writes_the_pinned_13_record(void) {
  dtlsrec r;
  u8      out[5 + DTLSREC_OVERHEAD];
  u64     seq = 9;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  CHECK(
      dtlsrec_write(&r, 3, DTLSREC_APP, dtlsrect_str("hello"), out, &seq) ==
      27);
  CHECK(seq == 0);
  CHECK(bytes_span_eq(wired_span_of(out, 27), wired_span_of(dtlsrect_r13, 27)));
}

/* 9147-005, -006, -012, -020 */
static void test_dtlsrec_reads_every_13_header_form(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  CHECK(dtlsrect_read(&r, dtlsrect_r13, 27, &at, &o) == DTLSREC_GOT);
  CHECK(at == 27 && o.type == DTLSREC_APP && o.epoch == 3 && o.seq == 0);
  CHECK(dtlsrect_eq(o.body, "hello"));
  CHECK(dtlsrect_read(&r, dtlsrect_short, 24, &at, &o) == DTLSREC_GOT);
  CHECK(at == 24 && o.seq == 1 && dtlsrect_eq(o.body, "hi"));
  r.rx[1].win.top = 0xfff0; /* the ones between were lost */
  CHECK(dtlsrect_read(&r, dtlsrect_far, 25, &at, &o) == DTLSREC_GOT);
  CHECK(o.seq == 0x10002 && dtlsrect_eq(o.body, "far"));
}

/* 9147-035, -036: a replay decrypts, so it is not a forgery, and is
 * dropped after that */
static void test_dtlsrec_13_replay_is_dropped(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  CHECK(dtlsrect_read(&r, dtlsrect_r13, 27, &at, &o) == DTLSREC_GOT);
  CHECK(dtlsrect_read(&r, dtlsrect_r13, 27, &at, &o) == DTLSREC_SKIP);
  CHECK(at == 27 && r.rx[1].win.top == 1 && r.rx[1].bad == 0);
}

/* 9147-038, -039, -043, -026: any changed byte, any cut: dropped, and the
 * window where it was. */
static void test_dtlsrec_13_forgeries_change_nothing(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  for (usz i = 0; i < 27; i++) {
    u8 f[27];
    bytes_memcpy(f, dtlsrect_r13, 27);
    f[i] ^= 1;
    CHECK(dtlsrect_read(&r, f, 27, &at, &o) != DTLSREC_GOT);
  }
  CHECK(r.rx[1].bad > 20);
  for (usz n = 0; n < 27; n++) {
    CHECK(dtlsrect_read(&r, dtlsrect_r13, n, &at, &o) != DTLSREC_GOT);
  }
  for (usz n = 0; n < 24; n++) {
    CHECK(dtlsrect_read(&r, dtlsrect_short, n, &at, &o) != DTLSREC_GOT);
  }
  CHECK(r.rx[1].win.top == 0);
  CHECK(dtlsrect_read(&r, dtlsrect_r13, 27, &at, &o) == DTLSREC_GOT);
}

/* 9147-127: a connection ID was never agreed; 9147-101: no such epoch */
static void test_dtlsrec_13_cid_and_unknown_epoch(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  u8          f[27];
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  bytes_memcpy(f, dtlsrect_r13, 27);
  f[0] |= 0x10;
  CHECK(dtlsrect_read(&r, f, 27, &at, &o) == DTLSREC_STOP);
  f[0] = 0x2d; /* epoch bits 1: epoch 1 or 5, not our 3 */
  CHECK(dtlsrect_read(&r, f, 27, &at, &o) == DTLSREC_SKIP && at == 27);
  f[0] = 0x2e; /* epoch 2: slot empty */
  CHECK(dtlsrect_read(&r, f, 27, &at, &o) == DTLSREC_SKIP && at == 27);
}

/* 9147-021, -120: two epochs at once; the third replaces the oldest */
static void test_dtlsrec_13_keeps_the_epoch_before(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  u8          s[32] = {7}, a[64], b[64];
  u64         seq;
  usz         at, an, bn;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  an = dtlsrec_write(&r, 3, DTLSREC_APP, dtlsrect_str("old"), a, &seq);
  bn = dtlsrec_write(&r, 3, DTLSREC_APP, dtlsrect_str("older"), b, &seq);
  dtlsrec_key13(r.rx, s, 4);
  CHECK(dtlsrect_read(&r, a, an, &at, &o) == DTLSREC_GOT && o.epoch == 3);
  dtlsrec_key13(r.rx, s, 5);
  CHECK(dtlsrect_read(&r, b, bn, &at, &o) == DTLSREC_SKIP);
}

/* 6347-001, -015, -016, 5246-005, -006, -007 */
static void test_dtlsrec_12_record_is_pinned(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  u8          out[5 + DTLSREC_OVERHEAD];
  u64         seq;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_12);
  r.tx[1].seq = 5;
  CHECK(
      dtlsrec_write(&r, 1, DTLSREC_APP, dtlsrect_str("hello"), out, &seq) ==
      42);
  CHECK(seq == 5);
  CHECK(bytes_span_eq(wired_span_of(out, 42), wired_span_of(dtlsrect_r12, 42)));
  CHECK(dtlsrect_read(&r, out, 42, &at, &o) == DTLSREC_GOT);
  CHECK(at == 42 && o.epoch == 1 && o.seq == 5 && dtlsrect_eq(o.body, "hello"));
}

/* 5246-008: the nonce in the record counts, not its number */
static void test_dtlsrec_12_foreign_explicit_nonce(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_12);
  CHECK(dtlsrect_read(&r, dtlsrect_r12x, 42, &at, &o) == DTLSREC_GOT);
  CHECK(o.seq == 6 && dtlsrect_eq(o.body, "hello"));
}

/* 6347-017, -019, -021, -023 */
static void test_dtlsrec_12_replay_and_forgery(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  dtlsrect_pair(&r, DTLSREC_MODE_12);
  for (usz i = 0; i < 42; i++) {
    u8 f[42];
    bytes_memcpy(f, dtlsrect_r12, 42);
    f[i] ^= 1;
    if (i != 4) { /* epoch 0 has no protection: the caller's business */
      CHECK(dtlsrect_read(&r, f, 42, &at, &o) != DTLSREC_GOT);
    }
  }
  for (usz n = 0; n < 42; n++) {
    CHECK(dtlsrect_read(&r, dtlsrect_r12, n, &at, &o) == DTLSREC_STOP);
  }
  CHECK(r.rx[1].win.top == 0);
  CHECK(dtlsrect_read(&r, dtlsrect_r12, 42, &at, &o) == DTLSREC_GOT);
  CHECK(dtlsrect_read(&r, dtlsrect_r12, 42, &at, &o) == DTLSREC_SKIP);
}

/* CVE-2026-75806: a fragment shorter than nonce and tag is only skipped */
static void test_dtlsrec_short_ciphertext_is_skipped(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  u8          f[13 + 24] = {23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0};
  dtlsrect_pair(&r, DTLSREC_MODE_12);
  for (u8 n = 0; n <= 24; n++) {
    f[12] = n;
    CHECK(dtlsrect_read(&r, f, 13 + (usz)n, &at, &o) == DTLSREC_SKIP);
    CHECK(at == 13 + (usz)n);
  }
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  for (u8 n = 0; n <= 17; n++) {
    u8 g[5 + 17] = {0x2f, 0, 0, 0, n};
    CHECK(dtlsrect_read(&r, g, 5 + (usz)n, &at, &o) == DTLSREC_SKIP);
    CHECK(at == 5 + (usz)n);
  }
}

/* CVE-2021-42144: a length that passes the datagram ends it before any
 * cryptography; the buffer ends where the datagram does. */
static void test_dtlsrec_length_past_the_datagram(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at = 0;
  u8 f[27], c[13 + 24] = {23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 25};
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  bytes_memcpy(f, dtlsrect_r13, 27);
  f[4]++;
  CHECK(dtlsrec_read(&r, wired_mspan_of(f, 27), &at, &o) == DTLSREC_STOP);
  CHECK(at == 0 && r.rx[1].bad == 0);
  f[3] = 0xff;
  CHECK(dtlsrec_read(&r, wired_mspan_of(f, 27), &at, &o) == DTLSREC_STOP);
  dtlsrect_pair(&r, DTLSREC_MODE_12);
  CHECK(dtlsrec_read(&r, wired_mspan_of(c, sizeof c), &at, &o) == DTLSREC_STOP);
  CHECK(at == 0 && r.rx[1].bad == 0);
}

/* 9147-035, -037, 6347-020, -022: the window's two ends */
static void test_dtlsrec_window_edges(void) {
  /* volatile: no compiler works the answers out from a shift too far */
  int (*volatile fresh)(const dtlsrec_win*, u64) = dtlsrec_win_fresh;
  dtlsrec_win w                                  = {0, 0};
  CHECK(dtlsrec_win_fresh(&w, 0));
  dtlsrec_win_mark(&w, 0);
  CHECK(!dtlsrec_win_fresh(&w, 0));
  dtlsrec_win_mark(&w, 100);
  CHECK(w.top == 101);
  CHECK(!dtlsrec_win_fresh(&w, 100) && dtlsrec_win_fresh(&w, 99));
  CHECK(dtlsrec_win_fresh(&w, 37) && !dtlsrec_win_fresh(&w, 36));
  for (u64 old = 1; old < 36; old++) { /* never seen, but too old to tell */
    CHECK(!fresh(&w, old));
  }
  dtlsrec_win_mark(&w, 37);
  CHECK(!dtlsrec_win_fresh(&w, 37) && dtlsrec_win_fresh(&w, 38));
  dtlsrec_win_mark(&w, 101);
  CHECK(!dtlsrec_win_fresh(&w, 100) && !dtlsrec_win_fresh(&w, 37));
  dtlsrec_win_mark(&w, 1000);
  CHECK(w.bits == 1);
}

/* 9147-020: nearest to the expected number */
static void test_dtlsrec_seq_near(void) {
  CHECK(dtlsrec_seq_near(0, 0, 16) == 0);
  CHECK(dtlsrec_seq_near(0, 0xffff, 16) == 0xffff);
  CHECK(dtlsrec_seq_near(0x10000, 0xffff, 16) == 0xffff);
  CHECK(dtlsrec_seq_near(0xffff, 0, 16) == 0x10000);
  CHECK(dtlsrec_seq_near(0x12345, 0x2340, 16) == 0x12340);
  for (u64 e = 128; e < 2000; e += 13) {
    for (u64 d = 0; d < 127; d++) {
      CHECK(dtlsrec_seq_near(e, (e + d) & 0xff, 8) == e + d);
      CHECK(dtlsrec_seq_near(e, (e - d) & 0xff, 8) == e - d);
    }
  }
}

static int dtlsrect_plain(int mode, u8 type, u8 epoch) {
  dtlsrec     r;
  dtlsrec_rec o;
  usz         at;
  u8          f[16] = {type, 0xfe, 0xff, 0, epoch, 0,   0,   0,
                       0,    0,    9,    0, 3,     'a', 'b', 'c'};
  dtlsrect_pair(&r, mode == DTLSREC_MODE_13 ? mode : DTLSREC_MODE_12);
  r.mode = mode;
  return dtlsrect_read(&r, f, 16, &at, &o) == DTLSREC_GOT && o.seq == 9 &&
         dtlsrect_eq(o.body, "abc");
}

/* 9147-003, -011, -013, 5246-029: which clear content types are readable
 * before and after the version is known, whatever version the header has.
 * 24 (heartbeat, CVE-2014-0160) never is. */
static void test_dtlsrec_plaintext_types(void) {
  for (int t = 0; t < 256; t++) {
    int alert = t == 21, hs = t == 22;
    CHECK(dtlsrect_plain(DTLSREC_MODE_NONE, (u8)t, 0) == hs);
    CHECK(
        dtlsrect_plain(DTLSREC_MODE_12, (u8)t, 0) ==
        (alert | hs | (t == 20) | (t == 23)));
    CHECK(
        dtlsrect_plain(DTLSREC_MODE_13, (u8)t, 0) == (alert | hs | (t == 26)));
  }
  CHECK(!dtlsrect_plain(DTLSREC_MODE_NONE, 22, 1));
  CHECK(!dtlsrect_plain(DTLSREC_MODE_13, 22, 1));
  CHECK(!dtlsrect_plain(DTLSREC_MODE_13, 22, 3));
}

/* 9147-001, -002, -014, -028 and the end of the numbers, -018, 6347-008 */
static void test_dtlsrec_plaintext_write_and_limits(void) {
  static const u8 want[16] = {22, 0xfe, 0xfd, 0, 0, 0,   0,   0,
                              0,  0,    1,    0, 3, 'a', 'b', 'c'};
  dtlsrec         r;
  u8              out[64];
  u64             seq;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  CHECK(dtlsrec_write(&r, 0, 22, dtlsrect_str("abc"), out, &seq) == 16);
  CHECK(dtlsrec_write(&r, 0, 22, dtlsrect_str("abc"), out, &seq) == 16);
  CHECK(seq == 1);
  CHECK(bytes_span_eq(wired_span_of(out, 16), wired_span_of(want, 16)));
  r.seq0      = (u64)1 << 48;
  r.tx[1].seq = (u64)1 << 48;
  CHECK(dtlsrec_write(&r, 0, 22, dtlsrect_str("abc"), out, &seq) == 0);
  CHECK(dtlsrec_write(&r, 3, 22, dtlsrect_str("abc"), out, &seq) == 0);
  CHECK(dtlsrec_write(&r, 2, 22, dtlsrect_str("abc"), out, &seq) == 0);
}

/* 9147-030, 6347-011: records back to back, a bad one between */
static void test_dtlsrec_many_in_one_datagram(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  u8          dg[27 + 27 + 24];
  usz         at = 0;
  wired_mspan d  = {dg, sizeof dg};
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  bytes_memcpy(dg, dtlsrect_r13, 27);
  bytes_memcpy(dg + 27, dtlsrect_r13, 27);
  dg[40] ^= 1;
  bytes_memcpy(dg + 54, dtlsrect_short, 24);
  CHECK(dtlsrec_read(&r, d, &at, &o) == DTLSREC_GOT);
  CHECK(dtlsrec_read(&r, d, &at, &o) == DTLSREC_SKIP);
  CHECK(
      dtlsrec_read(&r, d, &at, &o) == DTLSREC_GOT && dtlsrect_eq(o.body, "hi"));
  CHECK(dtlsrec_read(&r, d, &at, &o) == DTLSREC_STOP);
}

/* RFC 9846 5.2: an inner plaintext of zeros has no type */
static void test_dtlsrec_13_all_padding(void) {
  dtlsrec     r;
  dtlsrec_rec o;
  u8          out[64];
  u64         seq;
  usz         at, n;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  n = dtlsrec_write(&r, 3, 0, wired_span_of((const u8*)"\0\0", 2), out, &seq);
  CHECK(dtlsrect_read(&r, out, n, &at, &o) == DTLSREC_SKIP);
}

/* 9147-044 */
static void test_dtlsrec_worn(void) {
  dtlsrec r;
  dtlsrect_pair(&r, DTLSREC_MODE_13);
  r.rx[1].bad = DTLSREC_BAD_MAX;
  CHECK(!dtlsrec_worn(&r));
  r.rx[1].bad++;
  CHECK(dtlsrec_worn(&r));
}

void test_dtlsrec(void) {
  test_dtlsrec_writes_the_pinned_13_record();
  test_dtlsrec_reads_every_13_header_form();
  test_dtlsrec_13_replay_is_dropped();
  test_dtlsrec_13_forgeries_change_nothing();
  test_dtlsrec_13_cid_and_unknown_epoch();
  test_dtlsrec_13_keeps_the_epoch_before();
  test_dtlsrec_12_record_is_pinned();
  test_dtlsrec_12_foreign_explicit_nonce();
  test_dtlsrec_12_replay_and_forgery();
  test_dtlsrec_short_ciphertext_is_skipped();
  test_dtlsrec_length_past_the_datagram();
  test_dtlsrec_window_edges();
  test_dtlsrec_seq_near();
  test_dtlsrec_plaintext_types();
  test_dtlsrec_plaintext_write_and_limits();
  test_dtlsrec_many_in_one_datagram();
  test_dtlsrec_13_all_padding();
  test_dtlsrec_worn();
}
