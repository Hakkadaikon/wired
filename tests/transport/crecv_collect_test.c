#include "test.h"

static u8 g_crecv_collect_mem[2 * CRECV_BUF];

/* Build a CRYPTO frame (RFC 9000 19.6): type 0x06, varint offset, varint
 * length, data. Offsets/lengths here stay < 64 so each varint is one byte. */
static usz mk_crypto(u8* out, u8 offset, const u8* data, u8 len) {
  usz i    = 0;
  out[i++] = 0x06;
  out[i++] = offset;
  out[i++] = len;
  for (u8 j = 0; j < len; j++) {
    out[i++] = data[j];
  }
  return i;
}

static void test_crecv_single_offset0(void) {
  crecv    s;
  const u8 vd[] = {0x14, 0, 0, 32, 1, 2, 3, 4}; /* Finished hdr + body start */
  u8       frame[64];
  usz      n = mk_crypto(frame, 0, vd, sizeof vd);

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, frame, n) == 1);
  CHECK(s.received_to == sizeof vd);
  for (usz i = 0; i < sizeof vd; i++) {
    CHECK(g_crecv_collect_mem[i] == vd[i]);
  }
}

static void test_crecv_out_of_order(void) {
  crecv    s;
  const u8 a[] = {0xaa, 0xbb};
  const u8 b[] = {0xcc, 0xdd};
  u8       f[64];
  usz      n;

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  n = mk_crypto(f, 2, b, sizeof b); /* later chunk first */
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 0);        /* gap at start */
  n = mk_crypto(f, 0, a, sizeof a); /* now the head */
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 4);
  CHECK(g_crecv_collect_mem[0] == 0xaa);
  CHECK(g_crecv_collect_mem[3] == 0xdd);
}

static void test_crecv_two_frames_one_payload(void) {
  crecv    s;
  const u8 a[] = {1, 2};
  const u8 b[] = {3, 4};
  u8       f[64];
  usz      n = mk_crypto(f, 0, a, sizeof a);
  n += mk_crypto(f + n, 2, b, sizeof b);

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 4);
}

static void test_crecv_gap_stays_incomplete(void) {
  crecv    s;
  const u8 b[] = {9, 9};
  u8       f[64];
  usz      n = mk_crypto(f, 5, b, sizeof b); /* offset 5, nothing at 0..4 */

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 0);
}

static void test_crecv_ignores_non_crypto(void) {
  crecv    s;
  const u8 cd[] = {7, 7, 7};
  u8       f[64];
  usz      n = 0;
  f[n++]     = 0x00; /* PADDING */
  f[n++]     = 0x01; /* PING */
  n += mk_crypto(f + n, 0, cd, sizeof cd);

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == sizeof cd);
}

static void test_crecv_overflow_rejected(void) {
  crecv s;
  u8    f[8];
  usz   n = 0;
  /* offset CRECV_BUF - 1 as a 2-byte varint (0x4000 | value), length 2
   * ends one past CRECV_BUF -> rejected (RFC 9000 19.6 / 7.5). */
  f[n++] = 0x06;
  f[n++] = (u8)(0x40 | (CRECV_BUF - 1) >> 8);
  f[n++] = (u8)(CRECV_BUF - 1);
  f[n++] = 0x02; /* length 2 */
  f[n++] = 1;
  f[n++] = 2;

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 0);
  CHECK(s.overflow == 1);
}

/* RFC 9000 7.5: at least 4096 bytes of out-of-order CRYPTO data buffer --
 * a lone frame ending exactly at offset 4096 is held (not yet deliverable,
 * the prefix from 0 is missing) even at the Initial capacity, and one byte
 * further is past it. */
static void test_crecv_buffers_4096_out_of_order(void) {
  crecv s;
  u8    f[8];
  usz   n = 0;
  f[n++]  = 0x06;
  f[n++]  = 0x4f;
  f[n++]  = 0xfe; /* offset 0x0ffe = 4094 */
  f[n++]  = 0x02; /* length 2: ends at 4096 */
  f[n++]  = 1;
  f[n++]  = 2;

  crecv_init(&s, g_crecv_collect_mem, CRECV_INITIAL_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 0);
  CHECK(g_crecv_collect_mem[CRECV_INITIAL_BUF + 4095] == 1);
  f[2] = 0xff; /* offset 4095, length 2: ends at 4097 */
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 0);
  CHECK(s.overflow == 1);
}

/* crecv_truncate is self-contained: it pulls the contiguous prefix and the
 * high-water mark back to the cut, re-collecting past it starts from the cut,
 * and a cut beyond the buffer changes nothing. */
static void test_crecv_truncate_pulls_prefix_back(void) {
  crecv    s;
  const u8 d[] = {1, 2, 3, 4, 5, 6, 7, 8};
  const u8 e[] = {9, 9};
  u8       f[64];
  usz      n = mk_crypto(f, 0, d, sizeof d);

  crecv_init(&s, g_crecv_collect_mem, CRECV_BUF);
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  crecv_truncate(&s, g_crecv_collect_mem, CRECV_BUF + 1);
  CHECK(s.received_to == sizeof d);
  CHECK(s.top == sizeof d);
  crecv_truncate(&s, g_crecv_collect_mem, 4);
  CHECK(s.received_to == 4);
  CHECK(s.top == 4);
  n = mk_crypto(f, 6, e, sizeof e); /* bytes 4..5 are missing again */
  CHECK(crecv_collect(&s, g_crecv_collect_mem, f, n) == 1);
  CHECK(s.received_to == 4);
  CHECK(s.top == 8);
}

void test_crecv_collect(void) {
  test_crecv_truncate_pulls_prefix_back();
  test_crecv_buffers_4096_out_of_order();
  test_crecv_single_offset0();
  test_crecv_out_of_order();
  test_crecv_two_frames_one_payload();
  test_crecv_gap_stays_incomplete();
  test_crecv_ignores_non_crypto();
  test_crecv_overflow_rejected();
}
