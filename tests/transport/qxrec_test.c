#include "transport/qmux/rec/qxrec.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "test.h"

/* QMux record codec: draft-ietf-quic-qmux-02 3.2 (Size (i) + Frames). The
 * receiver state and the encoder buffers are static: QXREC_BUF is 16 KiB. */

static qxrec_rx qxrect_rx;
static u8       qxrect_out[QXREC_BUF];
static u8       qxrect_frames[QXREC_MAX + 2];

/* Callback log: each record's frames appended, lengths in order. */
typedef struct {
  u8  bytes[64];
  usz used;
  usz len[8];
  usz count;
} qxrect_log;

static int qxrect_collect(void* ctx, wired_span frames) {
  qxrect_log* g = ctx;
  bytes_memcpy(g->bytes + g->used, frames.p, frames.n);
  g->used += frames.n;
  g->len[g->count++] = frames.n;
  return 1;
}

static void test_qxrec_put_size_prefix(void) {
  static const u8 f[3]   = {1, 2, 3};
  static const u8 want[] = {3, 1, 2, 3};
  wired_obuf      ob     = obuf_of(qxrect_out, sizeof(qxrect_out));
  CHECK(qxrec_put(&ob, wired_span_of(f, 3), QXREC_DEFAULT_SIZE) == 4);
  CHECK(ob.len == 4 && ct_diffn(qxrect_out, want, 4) == 0);
}

static void test_qxrec_split_any_boundary(void) {
  static const u8 in[] = {2, 0xaa, 0xbb, 1, 0xcc};
  qxrect_log      g    = {0};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  for (usz i = 0; i < sizeof(in); i++) {
    CHECK(
        qxrec_feed(&qxrect_rx, wired_span_of(in + i, 1), qxrect_collect, &g) ==
        1);
  }
  CHECK(g.count == 2 && g.len[0] == 2 && g.len[1] == 1);
  CHECK(
      g.used == 3 && g.bytes[0] == 0xaa && g.bytes[1] == 0xbb &&
      g.bytes[2] == 0xcc);
}

static void test_qxrec_many_records_one_feed(void) {
  static const u8 in[] = {1, 0x10, 2, 0x20, 0x21, 1, 0x30};
  qxrect_log      g    = {0};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  CHECK(
      qxrec_feed(
          &qxrect_rx, wired_span_of(in, sizeof(in)), qxrect_collect, &g) == 1);
  CHECK(g.count == 3 && g.len[0] == 1 && g.len[1] == 2 && g.len[2] == 1);
  CHECK(
      g.bytes[0] == 0x10 && g.bytes[1] == 0x20 && g.bytes[2] == 0x21 &&
      g.bytes[3] == 0x30);
}

static void test_qxrec_size_zero_noop(void) {
  static const u8 in[] = {0};
  qxrect_log      g    = {0};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  CHECK(qxrec_feed(&qxrect_rx, wired_span_of(in, 1), qxrect_collect, &g) == 1);
  CHECK(g.count == 0 && qxrect_rx.empty == 1);
}

/* 0x7fff = 16383, one over QXREC_MAX: refused on the Size alone. */
static void test_qxrec_oversize_rejected_before_buffer(void) {
  static const u8 in[] = {0x7f, 0xff, 0};
  qxrect_log      g    = {0};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  CHECK(
      qxrec_feed(
          &qxrect_rx, wired_span_of(in, sizeof(in)), qxrect_collect, &g) == 0);
  CHECK(qxrect_rx.have == 0 && g.count == 0);
}

static void test_qxrec_put_refuses_over_peer_max(void) {
  wired_obuf ob = obuf_of(qxrect_out, sizeof(qxrect_out));
  CHECK(
      qxrec_put(
          &ob, wired_span_of(qxrect_frames, QXREC_MAX + 1),
          QXREC_DEFAULT_SIZE) == 0);
  CHECK(ob.len == 0);
  CHECK(
      qxrec_put(
          &ob, wired_span_of(qxrect_frames, QXREC_MAX), QXREC_DEFAULT_SIZE) ==
      QXREC_MAX + 2);
  CHECK(
      ob.len == QXREC_MAX + 2 && qxrect_out[0] == 0x7f &&
      qxrect_out[1] == 0xfe);
}

static void test_qxrec_put_no_room(void) {
  static const u8 f[3] = {1, 2, 3};
  wired_obuf      ob   = obuf_of(qxrect_out, 3);
  CHECK(qxrec_put(&ob, wired_span_of(f, 3), QXREC_DEFAULT_SIZE) == 0);
  CHECK(ob.len == 0);
}

static int qxrect_stop(void* ctx, wired_span frames) {
  (void)ctx;
  (void)frames;
  return 0;
}

static void test_qxrec_callback_stops(void) {
  static const u8 in[] = {1, 0x10, 1, 0x20};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  CHECK(
      qxrec_feed(&qxrect_rx, wired_span_of(in, sizeof(in)), qxrect_stop, 0) ==
      0);
}

/* Counts records and their lengths without copying (large records). */
typedef struct {
  usz count;
  usz last;
} qxrect_count;

static int qxrect_counter(void* ctx, wired_span frames) {
  qxrect_count* c = ctx;
  c->count++;
  c->last = frames.n;
  return 1;
}

/* Size 7f fe (16382 = QXREC_MAX) with all its Frames: exactly one record. */
static void test_qxrec_max_size_accepted(void) {
  qxrect_count c   = {0};
  qxrect_frames[0] = 0x7f;
  qxrect_frames[1] = 0xfe;
  CHECK(qxrec_rx_init(&qxrect_rx, QXREC_MAX) == 1);
  CHECK(
      qxrec_feed(
          &qxrect_rx, wired_span_of(qxrect_frames, QXREC_MAX + 2),
          qxrect_counter, &c) == 1);
  CHECK(c.count == 1 && c.last == QXREC_MAX && qxrect_rx.have == 0);
}

/* An 8-byte Size near 2^62 is refused on the Size alone. */
static void test_qxrec_huge_size_rejected(void) {
  static const u8 in[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 0};
  qxrect_count    c    = {0};
  qxrec_rx_init(&qxrect_rx, QXREC_MAX);
  CHECK(
      qxrec_feed(
          &qxrect_rx, wired_span_of(in, sizeof(in)), qxrect_counter, &c) == 0);
  CHECK(qxrect_rx.have == 0 && c.count == 0);
}

/* own_max must be what we advertised: max_record_size is never below the
 * 16382 default (draft-ietf-quic-qmux-02 5.2) and never above QXREC_MAX. */
static void test_qxrec_init_rejects_bad_own_max(void) {
  CHECK(qxrec_rx_init(&qxrect_rx, QXREC_MAX - 1) == 0);
  CHECK(qxrec_rx_init(&qxrect_rx, QXREC_MAX + 1) == 0);
  CHECK(qxrec_rx_init(&qxrect_rx, QXREC_MAX) == 1);
}

/* A record carries one or more frames (draft-ietf-quic-qmux-02 3.2). */
static void test_qxrec_put_refuses_empty(void) {
  wired_obuf ob = obuf_of(qxrect_out, sizeof(qxrect_out));
  CHECK(
      qxrec_put(&ob, wired_span_of(qxrect_frames, 0), QXREC_DEFAULT_SIZE) == 0);
  CHECK(ob.len == 0);
}

void test_qxrec(void) {
  test_qxrec_put_size_prefix();
  test_qxrec_split_any_boundary();
  test_qxrec_many_records_one_feed();
  test_qxrec_size_zero_noop();
  test_qxrec_oversize_rejected_before_buffer();
  test_qxrec_put_refuses_over_peer_max();
  test_qxrec_put_no_room();
  test_qxrec_callback_stops();
  test_qxrec_max_size_accepted();
  test_qxrec_huge_size_rejected();
  test_qxrec_init_rejects_bad_own_max();
  test_qxrec_put_refuses_empty();
}
