#include "tls/dtls/dtlsmsg.h"

#include "common/bytes/util/bytes.h"
#include "test.h"
#include "tls/dtls/dtls_put.h"

/* RFC 9147 5.2, 5.5 and RFC 6347 4.2.2, 4.2.3: reassembly. */

static dtlsmsg dtlsmsgt_m;
static u8      dtlsmsgt_body[DTLSMSG_ARENA];

/* Fragment off..off+n of message seq, len bytes, body byte i is 7i. */
static dtlsmsg_frag dtlsmsgt_frag(u32 seq, u32 len, u32 off, u32 n) {
  for (usz i = 0; i < sizeof dtlsmsgt_body; i++) {
    dtlsmsgt_body[i] = (u8)(i * 7);
  }
  return (dtlsmsg_frag){
      .type = 11,
      .len  = len,
      .seq  = seq,
      .off  = off,
      .flen = n,
      .p    = dtlsmsgt_body + off};
}

static int dtlsmsgt_add(u32 seq, u32 len, u32 off, u32 n) {
  dtlsmsg_frag f = dtlsmsgt_frag(seq, len, off, n);
  return dtlsmsg_add(&dtlsmsgt_m, &f);
}

/* The next message is whole and has the canonical header and body. */
static int dtlsmsgt_whole(u32 seq, u32 len) {
  dtlsmsg_whole w;
  if (!dtlsmsg_ready(&dtlsmsgt_m, &w)) {
    return 0;
  }
  return w.raw.n == DTLSMSG_HDR + len && w.raw.p[0] == 11 && w.type == 11 &&
         dtls_get24(w.raw.p + 1) == len && w.raw.p[5] == seq &&
         dtls_get24(w.raw.p + 6) == 0 && dtls_get24(w.raw.p + 9) == len &&
         bytes_span_eq(
             wired_span_of(w.raw.p + DTLSMSG_HDR, len),
             wired_span_of(dtlsmsgt_body, len));
}

/* 9147-073, 6347-040 */
static void test_dtlsmsg_in_and_out_of_order(void) {
  dtlsmsg_init(&dtlsmsgt_m);
  CHECK(dtlsmsgt_add(0, 1000, 0, 600) == DTLSMSG_KEPT);
  CHECK(!dtlsmsgt_whole(0, 1000));
  CHECK(dtlsmsgt_add(0, 1000, 600, 400) == DTLSMSG_KEPT);
  CHECK(dtlsmsgt_whole(0, 1000));
  dtlsmsg_init(&dtlsmsgt_m);
  CHECK(dtlsmsgt_add(0, 1000, 600, 400) == DTLSMSG_GAP);
  CHECK(dtlsmsgt_add(0, 1000, 0, 600) == DTLSMSG_GAP);
  CHECK(dtlsmsgt_whole(0, 1000));
}

/* 9147-074, 6347-041: overlaps and repetitions count bytes once */
static void test_dtlsmsg_overlap_and_repeat(void) {
  dtlsmsg_init(&dtlsmsgt_m);
  dtlsmsgt_add(0, 100, 0, 60);
  dtlsmsgt_add(0, 100, 0, 60);
  CHECK(!dtlsmsgt_whole(0, 100));
  dtlsmsgt_add(0, 100, 50, 49);
  CHECK(!dtlsmsgt_whole(0, 100));
  dtlsmsgt_add(0, 100, 20, 80);
  CHECK(dtlsmsgt_whole(0, 100));
}

static void test_dtlsmsg_byte_by_byte_backwards(void) {
  dtlsmsg_init(&dtlsmsgt_m);
  for (u32 i = 41; i-- > 0;) {
    CHECK(!dtlsmsgt_whole(0, 41));
    dtlsmsgt_add(0, 41, i, 1);
  }
  CHECK(dtlsmsgt_whole(0, 41));
}

/* 9147-063, -064, -065: later messages wait their turn; earlier are old */
static void test_dtlsmsg_queues_by_message_seq(void) {
  dtlsmsg_init(&dtlsmsgt_m);
  CHECK(dtlsmsgt_add(2, 30, 0, 30) == DTLSMSG_GAP);
  CHECK(dtlsmsgt_add(1, 0, 0, 0) == DTLSMSG_GAP);
  CHECK(!dtlsmsgt_whole(0, 0));
  CHECK(dtlsmsgt_add(0, 10, 0, 10) == DTLSMSG_KEPT);
  CHECK(dtlsmsgt_whole(0, 10));
  dtlsmsg_pop(&dtlsmsgt_m, 1);
  CHECK(dtlsmsgt_whole(1, 0));
  dtlsmsg_pop(&dtlsmsgt_m, 1);
  CHECK(dtlsmsgt_whole(2, 30));
  dtlsmsg_pop(&dtlsmsgt_m, 1);
  CHECK(dtlsmsg_empty(&dtlsmsgt_m) && dtlsmsgt_m.used == 0);
  CHECK(dtlsmsgt_add(1, 10, 0, 10) == DTLSMSG_OLD);
  CHECK(dtlsmsg_empty(&dtlsmsgt_m));
  CHECK(dtlsmsgt_add(3 + DTLSMSG_SLOTS, 10, 0, 10) == DTLSMSG_REFUSED);
  CHECK(dtlsmsgt_add(2 + DTLSMSG_SLOTS, 10, 0, 10) == DTLSMSG_GAP);
}

/* 9147-076, CVE-2026-33846, CVE-2014-0195: the bytes, type and length of a
 * message never change */
static void test_dtlsmsg_conflicts_change_nothing(void) {
  dtlsmsg_frag f;
  dtlsmsg_init(&dtlsmsgt_m);
  dtlsmsgt_add(0, 100, 0, 60);
  f = dtlsmsgt_frag(0, 100, 0, 60);
  dtlsmsgt_body[59] ^= 1;
  CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_CONFLICT);
  f = dtlsmsgt_frag(0, 8000, 60, 7940);
  CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_CONFLICT);
  f = dtlsmsgt_frag(0, 99, 60, 39);
  CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_CONFLICT);
  f      = dtlsmsgt_frag(0, 100, 60, 40);
  f.type = 12;
  CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_CONFLICT);
  CHECK(dtlsmsgt_add(0, 100, 60, 40) == DTLSMSG_KEPT);
  CHECK(dtlsmsgt_whole(0, 100));
}

static void test_dtlsmsg_replace_starts_over(void) {
  dtlsmsg_frag f = dtlsmsgt_frag(0, 50, 0, 50);
  dtlsmsg_init(&dtlsmsgt_m);
  dtlsmsgt_add(0, 100, 0, 60);
  dtlsmsg_replace(&dtlsmsgt_m, &f);
  CHECK(dtlsmsgt_whole(0, 50));
}

/* A message begun again, or begun where another was, holds none of the old
 * bytes, and its neighbour keeps its own. */
static void test_dtlsmsg_new_message_holds_nothing(void) {
  for (u32 len = 1; len <= 40; len++) {
    dtlsmsg_frag f;
    dtlsmsg_init(&dtlsmsgt_m);
    dtlsmsgt_add(1, len, 0, len);
    dtlsmsgt_add(0, 60, 0, 60);
    f = dtlsmsgt_frag(0, 61, 60, 1);
    dtlsmsg_replace(&dtlsmsgt_m, &f);
    CHECK(!dtlsmsgt_whole(0, 61));
    CHECK(dtlsmsgt_add(0, 61, 0, 60) == DTLSMSG_GAP);
    CHECK(dtlsmsgt_whole(0, 61));
    dtlsmsg_pop(&dtlsmsgt_m, 1);
    CHECK(dtlsmsgt_whole(1, len));
    dtlsmsg_pop(&dtlsmsgt_m, 1);
    CHECK(dtlsmsgt_add(2, 200, 199, 1) == DTLSMSG_GAP);
    CHECK(dtlsmsgt_add(2, 200, 0, 198) == DTLSMSG_GAP);
    CHECK(!dtlsmsgt_whole(2, 200)); /* octet 198 is missing */
  }
}

/* CVE-2026-95690: memory is fixed whatever length is declared, and no
 * queue can shut out the awaited message */
static void test_dtlsmsg_memory_is_bounded(void) {
  const u32 max = DTLSMSG_ARENA - DTLSMSG_HDR;
  dtlsmsg_init(&dtlsmsgt_m);
  CHECK(dtlsmsgt_add(0, max + 1, 0, 1) == DTLSMSG_REFUSED);
  CHECK(dtlsmsgt_add(0, 0xffffff, 0, 1) == DTLSMSG_REFUSED);
  CHECK(dtlsmsgt_add(1, max, 0, 1) == DTLSMSG_GAP);
  CHECK(dtlsmsgt_add(2, 1, 0, 1) == DTLSMSG_REFUSED);
  CHECK(dtlsmsgt_add(0, max, 0, max) == DTLSMSG_KEPT);
  CHECK(dtlsmsgt_whole(0, max));
}

/* Refused, and the messages queued behind stay: a length that never fits
 * makes no room. In either epoch. */
static void test_dtlsmsg_too_long_clears_nothing(void) {
  const u32 max = DTLSMSG_ARENA - DTLSMSG_HDR;
  for (u32 len = max + 1; len < 0x1000000; len = len * 2 + 1) {
    dtlsmsg_frag f = dtlsmsgt_frag(0, len, 0, 1);
    dtlsmsg_init(&dtlsmsgt_m);
    dtlsmsgt_add(1, 20, 0, 20);
    CHECK(dtlsmsgt_add(0, len, 0, 1) == DTLSMSG_REFUSED);
    f       = dtlsmsgt_frag(0, len, 0, 1);
    f.epoch = 1;
    CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_REFUSED);
    dtlsmsgt_add(0, 5, 0, 5);
    dtlsmsg_pop(&dtlsmsgt_m, 1);
    CHECK(dtlsmsgt_whole(1, 20));
  }
}

/* 5246-070: what came in an older epoch gives way, never mixes */
static void test_dtlsmsg_newer_epoch_wins(void) {
  dtlsmsg_frag  f;
  dtlsmsg_whole w;
  dtlsmsg_init(&dtlsmsgt_m);
  dtlsmsgt_add(0, 20, 0, 20);
  f       = dtlsmsgt_frag(0, 30, 0, 30);
  f.epoch = 1;
  CHECK(dtlsmsg_add(&dtlsmsgt_m, &f) == DTLSMSG_KEPT);
  CHECK(dtlsmsg_ready(&dtlsmsgt_m, &w) && w.epoch == 1);
  CHECK(dtlsmsgt_whole(0, 30));
  CHECK(dtlsmsgt_add(0, 30, 0, 30) == DTLSMSG_REFUSED);
  dtlsmsg_pop(&dtlsmsgt_m, 0);
  CHECK(!dtlsmsg_ready(&dtlsmsgt_m, &w) && dtlsmsgt_m.next == 0);
}

/* Truncated headers, ranges outside the message or the record, and the
 * empty fragment with an offset of CVE-2026-33845 */
static void test_dtlsmsg_take_checks_every_length(void) {
  u8           r[12 + 5] = {11, 0, 0, 9, 1, 2, 0, 0, 4, 0, 0, 5};
  dtlsmsg_frag f;
  usz          at = 0;
  CHECK(dtlsmsg_take(wired_span_of(r, 17), &at, &f) && at == 17);
  CHECK(f.type == 11 && f.len == 9 && f.seq == 0x102 && f.off == 4);
  CHECK(f.flen == 5 && f.p == r + 12);
  CHECK(!dtlsmsg_take(wired_span_of(r, 17), &at, &f) && at == 17);
  for (usz n = 0; n < 17; n++) {
    at = 0;
    CHECK(!dtlsmsg_take(wired_span_of(r, n), &at, &f) && at == 0);
  }
  at   = 0;
  r[8] = 5; /* ends at 10 of 9 */
  CHECK(!dtlsmsg_take(wired_span_of(r, 17), &at, &f));
  r[6]  = 0xff; /* off near 2^24 */
  r[11] = 0;
  CHECK(!dtlsmsg_take(wired_span_of(r, 17), &at, &f));
  r[6] = 0; /* empty, offset 5 */
  CHECK(!dtlsmsg_take(wired_span_of(r, 17), &at, &f));
  r[3] = r[8] = 0; /* an empty message */
  CHECK(dtlsmsg_take(wired_span_of(r, 12), &at, &f) && at == 12);
}

void test_dtlsmsg(void) {
  test_dtlsmsg_in_and_out_of_order();
  test_dtlsmsg_overlap_and_repeat();
  test_dtlsmsg_byte_by_byte_backwards();
  test_dtlsmsg_queues_by_message_seq();
  test_dtlsmsg_conflicts_change_nothing();
  test_dtlsmsg_replace_starts_over();
  test_dtlsmsg_new_message_holds_nothing();
  test_dtlsmsg_memory_is_bounded();
  test_dtlsmsg_too_long_clears_nothing();
  test_dtlsmsg_newer_epoch_wins();
  test_dtlsmsg_take_checks_every_length();
}
