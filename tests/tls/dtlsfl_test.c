#include "tls/dtls/dtlsfl.h"

#include "common/bytes/util/bytes.h"
#include "test.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlsmsg.h"
#include "tls/dtls/dtlsrec.h"

/* RFC 9147 5.5, 5.8, 7: the flight's cut and its acknowledgement. */

static dtlsfl dtlsflt_f;

static void dtlsflt_new(void) {
  bytes_memset(&dtlsflt_f, 0, sizeof dtlsflt_f);
  dtlsfl_begin(&dtlsflt_f);
}

static wired_span dtlsflt_add(u8 type, u32 body, u64 epoch) {
  wired_obuf o = dtlsfl_room(&dtlsflt_f);
  dtls_put8(&o, type);
  dtls_put24(&o, body);
  for (u32 i = 0; i < body; i++) {
    dtls_put8(&o, (u8)(i * 3));
  }
  return dtlsfl_add(&dtlsflt_f, o.len, epoch);
}

/* 9147-059, -061, -062, 6347-034 */
static void test_dtlsfl_header_and_message_seq(void) {
  static const u8 h0[12] = {2, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5};
  static const u8 h1[12] = {8, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0};
  wired_span      m;
  dtlsflt_new();
  m = dtlsflt_add(2, 5, 0);
  CHECK(m.n == 17 && bytes_span_eq(bytes_sub(m, 0, 12), wired_span_of(h0, 12)));
  CHECK(m.p[12] == 0 && m.p[16] == 12);
  m = dtlsflt_add(8, 256, 2);
  CHECK(bytes_span_eq(bytes_sub(m, 0, 12), wired_span_of(h1, 12)));
  dtlsfl_begin(&dtlsflt_f);
  m = dtlsflt_add(20, 0, 2);
  CHECK(m.n == 12 && m.p[5] == 2);
}

/* 9147-029, -033, -072, 6347-038, -039: fragments follow on each other,
 * fit a datagram and join to the message */
static void test_dtlsfl_fragments_rebuild_the_message(void) {
  static dtlsmsg m;
  u8             b[DTLSMSG_HDR + DTLSFL_FRAG];
  dtlsfl_chunk   c;
  dtlsmsg_whole  w;
  wired_span     msg;
  usz            k = 0, n = 0;
  dtlsflt_new();
  msg = dtlsflt_add(11, 2 * DTLSFL_FRAG + 1, 2);
  dtlsmsg_init(&m);
  for (; dtlsfl_get(&dtlsflt_f, k, b, &c); k += c.units, n++) {
    dtlsmsg_frag f  = {0};
    usz          at = 0;
    CHECK(c.type == DTLSREC_HS && c.epoch == 2);
    CHECK(c.n + DTLSREC_OVERHEAD <= 1200);
    CHECK(dtlsmsg_take(wired_span_of(b, c.n), &at, &f) && at == c.n);
    CHECK(dtlsmsg_add(&m, &f) == DTLSMSG_KEPT);
  }
  CHECK(k == 5 && n == 3);
  CHECK(dtlsmsg_ready(&m, &w) && bytes_span_eq(w.raw, msg));
}

/* 6347-053, 5246-013: ChangeCipherSpec has neither header nor message_seq */
static void test_dtlsfl_ccs(void) {
  u8           b[DTLSMSG_HDR + DTLSFL_FRAG];
  dtlsfl_chunk c;
  dtlsflt_new();
  dtlsfl_add_ccs(&dtlsflt_f);
  CHECK(dtlsflt_add(20, 12, 1).p[5] == 0);
  CHECK(dtlsfl_get(&dtlsflt_f, 0, b, &c));
  CHECK(c.type == DTLSREC_CCS && c.epoch == 0 && c.n == 1 && b[0] == 1);
  CHECK(dtlsfl_get(&dtlsflt_f, 1, b, &c) && c.epoch == 1 && c.n == 24);
  CHECK(!dtlsfl_get(&dtlsflt_f, 2, b, &c));
}

/* 9147-114, -115, -116: any transmission of a chunk acknowledges it */
static void test_dtlsfl_ack_by_record(void) {
  dtlsflt_new();
  dtlsflt_add(2, 5, 0);
  dtlsflt_add(8, 5, 2);
  dtlsfl_note(&dtlsflt_f, 0, 1, (dtlsack_rn){0, 0});
  dtlsfl_note(&dtlsflt_f, 1, 1, (dtlsack_rn){2, 0});
  dtlsfl_note(&dtlsflt_f, 0, 1, (dtlsack_rn){0, 1});
  dtlsfl_note(&dtlsflt_f, 1, 1, (dtlsack_rn){2, 1});
  CHECK(!dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){2, 7}));
  CHECK(!dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){3, 0}));
  CHECK(!dtlsfl_all_acked(&dtlsflt_f));
  CHECK(dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){2, 0}));
  CHECK(!dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){2, 1}));
  CHECK(dtlsfl_acked(&dtlsflt_f, 1) && !dtlsfl_acked(&dtlsflt_f, 0));
  CHECK(dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){0, 1}));
  CHECK(dtlsfl_all_acked(&dtlsflt_f));
}

/* A record number left by the flight before means nothing in this one */
static void test_dtlsfl_begin_forgets_records(void) {
  dtlsflt_new();
  dtlsflt_add(2, 5, 2);
  dtlsfl_note(&dtlsflt_f, 0, 1, (dtlsack_rn){2, 0});
  dtlsfl_begin(&dtlsflt_f);
  dtlsflt_add(24, 1, 3);
  CHECK(!dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){2, 0}));
  CHECK(!dtlsfl_ack(&dtlsflt_f, (dtlsack_rn){0, 0}));
}

/* More messages than there is room for are refused, not written */
static void test_dtlsfl_full(void) {
  dtlsflt_new();
  for (int i = 0; i < DTLSFL_MSGS; i++) {
    CHECK(dtlsflt_add(8, 1, 2).n == 13);
  }
  CHECK(dtlsflt_add(8, 1, 2).n == 0);
  CHECK(dtlsflt_f.n == DTLSFL_MSGS && dtlsflt_f.seq == DTLSFL_MSGS);
}

/* 9147-102, -111; CVE-2026-6679: the list never outgrows its buffer */
static void test_dtlsack_sorted_and_bounded(void) {
  dtlsack    a = {0};
  u8         b[DTLSACK_LEN];
  wired_span l;
  dtlsack_add(&a, (dtlsack_rn){2, 5});
  dtlsack_add(&a, (dtlsack_rn){3, 0});
  dtlsack_add(&a, (dtlsack_rn){2, 1});
  CHECK(dtlsack_write(&a, b) == 50 && b[1] == 48);
  CHECK(dtlsack_parse(wired_span_of(b, 50), &l) && l.n == 48);
  CHECK(dtlsack_at(l, 0).epoch == 2 && dtlsack_at(l, 0).seq == 1);
  CHECK(dtlsack_at(l, 1).epoch == 2 && dtlsack_at(l, 1).seq == 5);
  CHECK(dtlsack_at(l, 2).epoch == 3 && dtlsack_at(l, 2).seq == 0);
  for (u64 i = 10; i < 10 + DTLSACK_MAX; i++) {
    dtlsack_add(&a, (dtlsack_rn){3, i});
  }
  CHECK(a.n == DTLSACK_MAX && a.rn[0].seq == 10);
  CHECK(dtlsack_write(&a, b) == DTLSACK_LEN);
}

static void test_dtlsack_parse_rejects(void) {
  u8         b[40] = {0, 32};
  wired_span l;
  CHECK(dtlsack_parse(wired_span_of(b, 34), &l));
  CHECK(!dtlsack_parse(wired_span_of(b, 33), &l));
  CHECK(!dtlsack_parse(wired_span_of(b, 35), &l));
  CHECK(!dtlsack_parse(wired_span_of(b, 1), &l));
  b[1] = 15;
  CHECK(!dtlsack_parse(wired_span_of(b, 17), &l));
  b[1] = 0;
  CHECK(dtlsack_parse(wired_span_of(b, 2), &l) && l.n == 0);
}

void test_dtlsfl(void) {
  test_dtlsfl_header_and_message_seq();
  test_dtlsfl_fragments_rebuild_the_message();
  test_dtlsfl_ccs();
  test_dtlsfl_ack_by_record();
  test_dtlsfl_begin_forgets_records();
  test_dtlsfl_full();
  test_dtlsack_sorted_and_bounded();
  test_dtlsack_parse_rejects();
}
