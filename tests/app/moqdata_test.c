#include "app/moqt/data/moqdata.h"

#include "app/http3/server/srvloop/srvloop.h"
#include "app/moqt/vi/moqvi.h"
#include "common/bytes/util/ct.h"
#include "moqt_golden.h"
#include "test.h"

/* @file
 * draft-ietf-moq-transport-19 data-plane tests, pinned to the shared golden
 * vectors (tests/app/moqt_golden.h, generated from
 * examples/moqt_chat/testvectors/moqt_golden.json).
 *
 * Test list:
 * - stream classification: 5 goldens (control/fetch/subgroup/padding/
 *   unknown); truncated input -> insufficient
 * - SUBGROUP_HEADER Type: 4 accept / 4 reject goldens; bit accessors pinned
 *   to the golden field values
 * - SUBGROUP_HEADER take: both golden streams; explicit Subgroup ID (mode
 *   0b10); deferred Subgroup ID (mode 0b01) + resolve; invalid Type ->
 *   violation; truncation -> insufficient
 * - SUBGROUP_HEADER put: both golden headers byte-exact; invalid Type ->
 *   violation; no room -> insufficient
 * - Object take: both golden streams end-to-end; Object ID delta chain;
 *   overflow boundary (wrap-free); Status 0x0/0x3/0x4 accepted, unknown ->
 *   violation; properties on non-Normal -> violation; properties skipped;
 *   truncation -> insufficient; a length field that would wrap the cursor
 *   (2^64-9, 2^64-1) or exceed it (2^62-1) -> insufficient, cursor
 *   untouched; exact-fit / one-past-the-end boundaries at the WT receive
 *   buffer size
 * - Object put + one-message builder: golden byte match; no room
 */

static int span_eq(wired_span a, const u8* p, usz n) {
  if (a.n != n) {
    return 0;
  }
  for (usz i = 0; i < n; i++) {
    if (a.p[i] != p[i]) {
      return 0;
    }
  }
  return 1;
}

static void check_classify(wired_span in, int kind, usz want_off) {
  usz off = 0;
  CHECK(moqdata_classify(in, &off) == kind);
  CHECK(off == want_off);
}

/* TEST: unidirectional stream type classification, all 5 goldens (3.4). */
static void test_moqdata_classify_golden(void) {
  check_classify(
      wired_span_of(
          g_moqt_data_stream_type_control, G_MOQT_DATA_STREAM_TYPE_CONTROL_LEN),
      MOQDATA_STREAM_CONTROL, 2);
  check_classify(
      wired_span_of(
          g_moqt_data_stream_type_fetch, G_MOQT_DATA_STREAM_TYPE_FETCH_LEN),
      MOQDATA_STREAM_FETCH, 1);
  check_classify(
      wired_span_of(
          g_moqt_data_stream_type_subgroup,
          G_MOQT_DATA_STREAM_TYPE_SUBGROUP_LEN),
      MOQDATA_STREAM_SUBGROUP, 1);
  check_classify(
      wired_span_of(
          g_moqt_data_stream_type_padding, G_MOQT_DATA_STREAM_TYPE_PADDING_LEN),
      MOQDATA_STREAM_PADDING, 5);
  check_classify(
      wired_span_of(
          g_moqt_data_stream_type_unknown, G_MOQT_DATA_STREAM_TYPE_UNKNOWN_LEN),
      MOQDATA_STREAM_UNKNOWN, 1);
}

/* TEST: classification with a truncated type varint -> insufficient. */
static void test_moqdata_classify_truncated(void) {
  check_classify(wired_span_of(0, 0), MOQDATA_STREAM_INSUFFICIENT, 0);
  /* first 2 bytes of the 5-byte padding type varint */
  check_classify(
      wired_span_of(g_moqt_data_stream_type_padding, 2),
      MOQDATA_STREAM_INSUFFICIENT, 0);
}

/* TEST: Type accept/reject, the 8 golden values (11.4.2). */
static void test_moqdata_type_valid_golden(void) {
  CHECK(moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X10_TYPE));
  CHECK(moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X34_TYPE));
  CHECK(moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X59_TYPE));
  CHECK(moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X7B_TYPE));
  CHECK(!moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X20_NO_BIT4_TYPE));
  CHECK(!moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X0F_BELOW_RANGE_TYPE));
  CHECK(!moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X16_MODE3_TYPE));
  CHECK(!moqdata_type_valid(G_MOQT_DATA_SUBGROUP_TYPE_0X7E_MODE3_TYPE));
  /* boundary: bit7 set is outside 0b0XX1XXXX even with bit4 set */
  CHECK(!moqdata_type_valid(0x90));
}

/* TEST: Type bit accessors match the golden JSON field values. */
static void test_moqdata_type_bits_golden(void) {
  /* 0x10: everything off, mode 0b00 */
  CHECK(!moqdata_type_props(0x10));
  CHECK(moqdata_type_sgid_mode(0x10) == 0);
  CHECK(!moqdata_type_default_priority(0x10));
  /* 0x34: mode 0b10, default priority */
  CHECK(!moqdata_type_props(0x34));
  CHECK(moqdata_type_sgid_mode(0x34) == 2);
  CHECK(moqdata_type_default_priority(0x34));
  /* 0x59: properties, end of group, first object */
  CHECK(moqdata_type_props(0x59));
  CHECK(moqdata_type_sgid_mode(0x59) == 0);
  CHECK(!moqdata_type_default_priority(0x59));
  /* 0x7b: properties, mode 0b01, end of group, default prio, first */
  CHECK(moqdata_type_props(0x7b));
  CHECK(moqdata_type_sgid_mode(0x7b) == 1);
  CHECK(moqdata_type_default_priority(0x7b));
  /* END_OF_GROUP (0x08) and FIRST_OBJECT (0x40), 11.4.2 */
  CHECK(!moqdata_type_end_of_group(0x10) && !moqdata_type_first_object(0x10));
  CHECK(moqdata_type_end_of_group(0x59) && moqdata_type_first_object(0x59));
  CHECK(moqdata_type_end_of_group(0x38) && !moqdata_type_first_object(0x38));
  CHECK(!moqdata_type_end_of_group(0x70) && moqdata_type_first_object(0x70));
}

/* TEST: header of the basic golden stream (type 0x70, default priority,
 * mode 0b00). */
static void test_moqdata_subhdr_take_basic(void) {
  wired_span in = wired_span_of(
      g_moqt_data_subgroup_stream_basic, G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN);
  moqdata_subhdr h;
  usz            off = 0;
  CHECK(moqdata_subhdr_take(in, &off, &h) == MOQDATA_OK);
  CHECK(off == 3);
  CHECK(h.type == 0x70);
  CHECK(h.track_alias == 1);
  CHECK(h.group_id == 0);
  CHECK(h.subgroup_id == 0);
  CHECK(!h.subgroup_id_pending);
  CHECK(moqdata_type_default_priority(h.type));
}

/* TEST: header of the status/end-of-group golden stream (type 0x18,
 * explicit priority 128). */
static void test_moqdata_subhdr_take_status_eog(void) {
  wired_span in = wired_span_of(
      g_moqt_data_subgroup_stream_status_eog,
      G_MOQT_DATA_SUBGROUP_STREAM_STATUS_EOG_LEN);
  moqdata_subhdr h;
  usz            off = 0;
  CHECK(moqdata_subhdr_take(in, &off, &h) == MOQDATA_OK);
  CHECK(off == 4);
  CHECK(h.type == 0x18);
  CHECK(h.track_alias == 1);
  CHECK(h.group_id == 0);
  CHECK(h.priority == 128);
  CHECK(!moqdata_type_default_priority(h.type));
}

/* TEST: mode 0b10 carries an explicit Subgroup ID field. */
static void test_moqdata_subhdr_take_mode2(void) {
  static const u8 in[] = {0x14, 0x01, 0x02, 0x07, 0x2a};
  moqdata_subhdr  h;
  usz             off = 0;
  CHECK(
      moqdata_subhdr_take(wired_span_of(in, sizeof in), &off, &h) ==
      MOQDATA_OK);
  CHECK(off == 5);
  CHECK(h.subgroup_id == 7);
  CHECK(!h.subgroup_id_pending);
  CHECK(h.priority == 0x2a);
}

/* TEST: mode 0b01 defers the Subgroup ID to the first Object ID. */
static void test_moqdata_subhdr_take_mode1_resolve(void) {
  static const u8 in[] = {0x12, 0x01, 0x02, 0x2a};
  moqdata_subhdr  h;
  usz             off = 0;
  CHECK(
      moqdata_subhdr_take(wired_span_of(in, sizeof in), &off, &h) ==
      MOQDATA_OK);
  CHECK(off == 4);
  CHECK(h.subgroup_id_pending);
  moqdata_subhdr_resolve(&h, 5);
  CHECK(!h.subgroup_id_pending);
  CHECK(h.subgroup_id == 5);
  /* resolve on a non-pending header is a no-op */
  moqdata_subhdr_resolve(&h, 9);
  CHECK(h.subgroup_id == 5);
}

/* TEST: invalid Type on the wire -> violation, cursor untouched. */
static void test_moqdata_subhdr_take_bad_type(void) {
  static const u8 mode3[]  = {0x16, 0x01, 0x00};
  static const u8 nobit4[] = {0x20, 0x01, 0x00};
  moqdata_subhdr  h;
  usz             off = 0;
  CHECK(
      moqdata_subhdr_take(wired_span_of(mode3, sizeof mode3), &off, &h) ==
      MOQDATA_R_HDR);
  CHECK(
      moqdata_subhdr_take(wired_span_of(nobit4, sizeof nobit4), &off, &h) ==
      MOQDATA_R_HDR);
  CHECK(off == 0);
}

/* TEST: header cut short at every field -> insufficient, cursor untouched. */
static void test_moqdata_subhdr_take_truncated(void) {
  moqdata_subhdr h;
  for (usz n = 0; n < 3; n++) {
    usz off = 0;
    CHECK(
        moqdata_subhdr_take(
            wired_span_of(g_moqt_data_subgroup_stream_basic, n), &off, &h) ==
        MOQDATA_INSUFFICIENT);
    CHECK(off == 0);
  }
  for (usz n = 0; n < 4; n++) {
    usz off = 0;
    CHECK(
        moqdata_subhdr_take(
            wired_span_of(g_moqt_data_subgroup_stream_status_eog, n), &off,
            &h) == MOQDATA_INSUFFICIENT);
    CHECK(off == 0);
  }
}

/* TEST: header put reproduces both golden headers byte-exactly. */
static void test_moqdata_subhdr_put_golden(void) {
  u8             out[8];
  usz            off   = 0;
  moqdata_subhdr basic = {0};
  moqdata_subhdr eog   = {0};
  basic.type           = 0x70;
  basic.track_alias    = 1;
  eog.type             = 0x18;
  eog.track_alias      = 1;
  eog.priority         = 128;
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, sizeof out), &off, &basic) ==
      MOQDATA_OK);
  CHECK(span_eq(wired_span_of(out, off), g_moqt_data_subgroup_stream_basic, 3));
  off = 0;
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, sizeof out), &off, &eog) ==
      MOQDATA_OK);
  CHECK(span_eq(
      wired_span_of(out, off), g_moqt_data_subgroup_stream_status_eog, 4));
}

/* TEST: put rejects an invalid Type; reports no-room without advancing. */
static void test_moqdata_subhdr_put_errors(void) {
  u8             out[8];
  usz            off = 0;
  moqdata_subhdr h   = {0};
  h.type             = 0x16; /* mode 0b11: reserved */
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, sizeof out), &off, &h) ==
      MOQDATA_VIOLATION);
  h.type = 0x18; /* needs 4 bytes, give 3 */
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, 3), &off, &h) ==
      MOQDATA_INSUFFICIENT);
  CHECK(off == 0);
}

/* TEST: the basic golden stream decodes to one Object: id 0, payload
 * "hi", Normal status (implicit for non-empty payload). */
static void test_moqdata_obj_take_basic_stream(void) {
  wired_span in = wired_span_of(
      g_moqt_data_subgroup_stream_basic, G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN);
  moqdata_subhdr h;
  moqdata_obj    o;
  usz            off = 0;
  CHECK(moqdata_subhdr_take(in, &off, &h) == MOQDATA_OK);
  moqdata_objseq seq = moqdata_objseq_of(h.type);
  CHECK(moqdata_obj_take(in, &off, &seq, &o) == MOQDATA_OK);
  CHECK(off == in.n);
  CHECK(o.object_id == 0);
  CHECK(o.status == 0);
  CHECK(span_eq(o.payload, (const u8*)"hi", 2));
}

/* TEST: the status/eog golden stream decodes to two Objects; the second
 * has Object ID prev+delta+1 = 1 and explicit EndOfGroup status 0x3. */
static void test_moqdata_obj_take_status_eog_stream(void) {
  wired_span in = wired_span_of(
      g_moqt_data_subgroup_stream_status_eog,
      G_MOQT_DATA_SUBGROUP_STREAM_STATUS_EOG_LEN);
  moqdata_subhdr h;
  moqdata_obj    o;
  usz            off = 0;
  CHECK(moqdata_subhdr_take(in, &off, &h) == MOQDATA_OK);
  moqdata_objseq seq = moqdata_objseq_of(h.type);
  CHECK(moqdata_obj_take(in, &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.object_id == 0);
  CHECK(span_eq(o.payload, (const u8*)"hi", 2));
  CHECK(moqdata_obj_take(in, &off, &seq, &o) == MOQDATA_OK);
  CHECK(off == in.n);
  CHECK(o.object_id == 1);
  CHECK(o.status == 0x3);
  CHECK(o.payload.n == 0);
}

/* TEST: Object ID delta chain: first = delta, then prev + delta + 1. */
static void test_moqdata_obj_take_delta_chain(void) {
  static const u8 in[] = {0x05, 0x01, 0x41, 0x02, 0x01, 0x42};
  moqdata_objseq  seq  = moqdata_objseq_of(0x10);
  moqdata_obj     o;
  usz             off = 0;
  wired_span      s   = wired_span_of(in, sizeof in);
  CHECK(moqdata_obj_take(s, &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.object_id == 5);
  CHECK(moqdata_obj_take(s, &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.object_id == 8);
  CHECK(off == sizeof in);
}

/* TEST: cumulative Object ID overflow -> violation, checked without u64
 * wrap; the exact 2^64-1 boundary is still accepted. */
static void test_moqdata_obj_take_id_overflow(void) {
  /* delta 0, payload length 0, explicit Normal status */
  static const u8 one[] = {0x00, 0x00, 0x00};
  wired_span      s     = wired_span_of(one, sizeof one);
  moqdata_obj     o;
  moqdata_objseq  seq = moqdata_objseq_of(0x10);
  usz             off = 0;
  seq.have_prev       = 1;
  seq.prev_id         = (u64)-1 - 1; /* 2^64-2: +0+1 lands exactly on max */
  CHECK(moqdata_obj_take(s, &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.object_id == (u64)-1);
  off = 0;
  CHECK(moqdata_obj_take(s, &off, &seq, &o) == MOQDATA_R_DELTA);
  CHECK(off == 0);
  /* first object: delta alone may be 2^64-1 (no +1 applied) */
  static const u8 max[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                           0xff, 0xff, 0xff, 0x00, 0x00};
  moqdata_objseq  fresh = moqdata_objseq_of(0x10);
  off                   = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(max, sizeof max), &off, &fresh, &o) ==
      MOQDATA_OK);
  CHECK(o.object_id == (u64)-1);
}

/* TEST: Status 0x0/0x3/0x4 accepted; unknown values -> violation. */
static void test_moqdata_obj_take_status_values(void) {
  static const u8 normal[] = {0x00, 0x00, 0x00};
  static const u8 eot[]    = {0x00, 0x00, 0x04};
  static const u8 bad1[]   = {0x00, 0x00, 0x01};
  static const u8 bad5[]   = {0x00, 0x00, 0x05};
  moqdata_obj     o;
  usz             off;
  moqdata_objseq  seq;
  seq = moqdata_objseq_of(0x10);
  off = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(normal, 3), &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.status == 0x0);
  seq = moqdata_objseq_of(0x10);
  off = 0;
  CHECK(moqdata_obj_take(wired_span_of(eot, 3), &off, &seq, &o) == MOQDATA_OK);
  CHECK(o.status == 0x4);
  seq = moqdata_objseq_of(0x10);
  off = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(bad1, 3), &off, &seq, &o) ==
      MOQDATA_R_STATUS);
  CHECK(off == 0);
  seq = moqdata_objseq_of(0x10);
  off = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(bad5, 3), &off, &seq, &o) ==
      MOQDATA_R_STATUS);
}

/* TEST: PROPERTIES bit set: Properties Length is read and skipped; a
 * non-empty Properties on a non-Normal Object -> violation; an empty one
 * is allowed. */
static void test_moqdata_obj_take_properties(void) {
  /* delta 0, props len 2 (skipped), payload len 1, 'X' */
  static const u8 props_ok[] = {0x00, 0x02, 0xaa, 0xbb, 0x01, 0x58};
  /* delta 0, props len 2, payload len 0, status EndOfGroup */
  static const u8 props_eog[] = {0x00, 0x02, 0xaa, 0xbb, 0x00, 0x03};
  /* delta 0, props len 0, payload len 0, status EndOfGroup */
  static const u8 empty_eog[] = {0x00, 0x00, 0x00, 0x03};
  moqdata_obj     o;
  usz             off;
  moqdata_objseq  seq;
  seq = moqdata_objseq_of(0x11); /* PROPERTIES bit set */
  CHECK(seq.has_props);
  off = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(props_ok, sizeof props_ok), &off, &seq, &o) ==
      MOQDATA_OK);
  CHECK(off == sizeof props_ok);
  CHECK(span_eq(o.payload, (const u8*)"X", 1));
  seq = moqdata_objseq_of(0x11);
  off = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(props_eog, sizeof props_eog), &off, &seq, &o) ==
      MOQDATA_R_STATUS);
  seq = moqdata_objseq_of(0x11);
  off = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(empty_eog, sizeof empty_eog), &off, &seq, &o) ==
      MOQDATA_OK);
  CHECK(o.status == 0x3);
}

/* TEST: input ending mid-Object -> insufficient, cursor untouched. */
static void test_moqdata_obj_take_truncated(void) {
  moqdata_obj o;
  /* basic golden stream cut inside the object (header is 3 bytes) */
  for (usz n = 3; n < G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN; n++) {
    moqdata_objseq seq = moqdata_objseq_of(0x70);
    usz            off = 3;
    CHECK(
        moqdata_obj_take(
            wired_span_of(g_moqt_data_subgroup_stream_basic, n), &off, &seq,
            &o) == MOQDATA_INSUFFICIENT);
    CHECK(off == 3);
    CHECK(!seq.have_prev);
  }
  /* zero payload length but the status varint is missing */
  static const u8 nostatus[] = {0x00, 0x00};
  moqdata_objseq  seq        = moqdata_objseq_of(0x10);
  usz             off        = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(nostatus, sizeof nostatus), &off, &seq, &o) ==
      MOQDATA_INSUFFICIENT);
  /* PROPERTIES bit set but the length varint is missing */
  static const u8 onlydelta[] = {0x00};
  moqdata_objseq  pseq        = moqdata_objseq_of(0x11);
  off                         = 0;
  CHECK(
      moqdata_obj_take(
          wired_span_of(onlydelta, sizeof onlydelta), &off, &pseq, &o) ==
      MOQDATA_INSUFFICIENT);
}

/* TEST: Object put: payload form, explicit-Normal empty form, status
 * form; no room -> insufficient without advancing. */
static void test_moqdata_obj_put(void) {
  static const u8 want_pay[]    = {0x00, 0x02, 0x68, 0x69};
  static const u8 want_empty[]  = {0x00, 0x00, 0x00};
  static const u8 want_status[] = {0x00, 0x00, 0x03};
  u8              out[8];
  usz             off = 0;
  CHECK(
      moqdata_obj_put(
          wired_mspan_of(out, sizeof out), &off, 0,
          wired_span_of((const u8*)"hi", 2)) == MOQDATA_OK);
  CHECK(span_eq(wired_span_of(out, off), want_pay, sizeof want_pay));
  off = 0;
  CHECK(
      moqdata_obj_put(
          wired_mspan_of(out, sizeof out), &off, 0, wired_span_of(0, 0)) ==
      MOQDATA_OK);
  CHECK(span_eq(wired_span_of(out, off), want_empty, sizeof want_empty));
  off = 0;
  CHECK(
      moqdata_obj_put_status(wired_mspan_of(out, sizeof out), &off, 0, 0x3) ==
      MOQDATA_OK);
  CHECK(span_eq(wired_span_of(out, off), want_status, sizeof want_status));
  off = 0;
  CHECK(
      moqdata_obj_put(
          wired_mspan_of(out, 3), &off, 0, wired_span_of((const u8*)"hi", 2)) ==
      MOQDATA_INSUFFICIENT);
  CHECK(off == 0);
}

/* TEST: a one-chunk blob frames as the basic golden stream: Type 0x70,
 * alias 1, Group 0, one Object "hi" (FIRST_OBJECT set, ID Delta 0). */
static void test_moqdata_blob_build_golden(void) {
  u8  out[G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN];
  usz n = moqdata_blob_build(
      wired_mspan_of(out, sizeof out), 1, wired_span_of((const u8*)"hi", 2));
  CHECK(span_eq(
      wired_span_of(out, n), g_moqt_data_subgroup_stream_basic,
      G_MOQT_DATA_SUBGROUP_STREAM_BASIC_LEN));
}

/* TEST: the status/eog golden stream is reproduced by the put path
 * (header + payload object + status object). */
static void test_moqdata_put_path_status_eog_golden(void) {
  u8             out[16];
  usz            off = 0;
  moqdata_subhdr h   = {0};
  h.type             = 0x18;
  h.track_alias      = 1;
  h.priority         = 128;
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, sizeof out), &off, &h) ==
      MOQDATA_OK);
  CHECK(
      moqdata_obj_put(
          wired_mspan_of(out, sizeof out), &off, 0,
          wired_span_of((const u8*)"hi", 2)) == MOQDATA_OK);
  CHECK(
      moqdata_obj_put_status(wired_mspan_of(out, sizeof out), &off, 0, 0x3) ==
      MOQDATA_OK);
  CHECK(span_eq(
      wired_span_of(out, off), g_moqt_data_subgroup_stream_status_eog,
      G_MOQT_DATA_SUBGROUP_STREAM_STATUS_EOG_LEN));
}

/* ===== multi-Object blob builder ===== */

#define MOQDATA_TEST_BLOB_MAX (2 * MOQDATA_BLOB_CHUNK + 1)
static u8 g_moqdata_blob[MOQDATA_TEST_BLOB_MAX];
static u8 g_moqdata_blob_wire[MOQDATA_BLOB_WIRE_CAP(MOQDATA_TEST_BLOB_MAX)];
static u8 g_moqdata_blob_back[MOQDATA_TEST_BLOB_MAX];

/* Decodes one framed blob (SUBGROUP_HEADER + Objects) back into out,
 * checking the header's fixed shape, Object IDs 0,1,2,... and every payload
 * within (0, CHUNK]. Returns the byte count recovered, (usz)-1 on any
 * decode failure. */
static usz moqdata_test_unframe_blob(
    wired_span wire, u64 alias, u8* out, usz* n_objects) {
  usz            off = 0;
  moqdata_subhdr hdr;
  if (moqdata_subhdr_take(wire, &off, &hdr) != MOQDATA_OK) {
    return (usz)-1;
  }
  if (hdr.type != 0x70 || hdr.track_alias != alias || hdr.group_id != 0) {
    return (usz)-1;
  }
  moqdata_objseq seq = moqdata_objseq_of(hdr.type);
  usz            n   = 0;
  *n_objects         = 0;
  while (off < wire.n) {
    moqdata_obj obj;
    if (moqdata_obj_take(wire, &off, &seq, &obj) != MOQDATA_OK) {
      return (usz)-1;
    }
    if (obj.object_id != *n_objects) {
      return (usz)-1;
    }
    if (obj.payload.n == 0 || obj.payload.n > MOQDATA_BLOB_CHUNK) {
      return (usz)-1;
    }
    for (usz i = 0; i < obj.payload.n; i++) {
      out[n + i] = obj.payload.p[i];
    }
    n += obj.payload.n;
    (*n_objects)++;
  }
  return n;
}

/* One blob_build round-trip at size n: framed length within the cap
 * macro's bound, ceil(n / CHUNK) Objects, bytes recovered verbatim. */
static void moqdata_test_blob_roundtrip_n(usz n) {
  for (usz i = 0; i < n; i++) {
    g_moqdata_blob[i] = (u8)(i * 7 + 3);
  }
  usz wl = moqdata_blob_build(
      wired_mspan_of(g_moqdata_blob_wire, sizeof g_moqdata_blob_wire), 8,
      wired_span_of(g_moqdata_blob, n));
  CHECK(wl > n);
  CHECK(wl <= MOQDATA_BLOB_WIRE_CAP(n));
  usz n_obj = 0;
  usz back  = moqdata_test_unframe_blob(
      wired_span_of(g_moqdata_blob_wire, wl), 8, g_moqdata_blob_back, &n_obj);
  CHECK(back == n);
  CHECK(n_obj == (n + MOQDATA_BLOB_CHUNK - 1) / MOQDATA_BLOB_CHUNK);
  CHECK(ct_diffn(g_moqdata_blob, g_moqdata_blob_back, n) == 0);
}

static void test_moqdata_blob_build_roundtrip_at_boundaries(void) {
  moqdata_test_blob_roundtrip_n(1);
  moqdata_test_blob_roundtrip_n(MOQDATA_BLOB_CHUNK - 1);
  moqdata_test_blob_roundtrip_n(MOQDATA_BLOB_CHUNK);
  moqdata_test_blob_roundtrip_n(MOQDATA_BLOB_CHUNK + 1);
  moqdata_test_blob_roundtrip_n(2 * MOQDATA_BLOB_CHUNK);
  moqdata_test_blob_roundtrip_n(2 * MOQDATA_BLOB_CHUNK + 1);
}

/* An empty blob and a buffer too small for the framing both yield 0. */
static void test_moqdata_blob_build_rejects_empty_and_short_buf(void) {
  u8 small[100];
  CHECK(
      moqdata_blob_build(
          wired_mspan_of(small, sizeof small), 8, wired_span_of(0, 0)) == 0);
  for (usz i = 0; i < 100; i++) {
    g_moqdata_blob[i] = (u8)i;
  }
  CHECK(
      moqdata_blob_build(
          wired_mspan_of(small, sizeof small), 8,
          wired_span_of(g_moqdata_blob, 100)) == 0);
}

/* blob_build into wire[0..cap) with wire pre-filled by a 0xA5 sentinel. */
static usz moqdata_test_blob_build_sentinel(usz cap, usz n) {
  for (usz i = 0; i < sizeof g_moqdata_blob_wire; i++) {
    g_moqdata_blob_wire[i] = 0xA5;
  }
  return moqdata_blob_build(
      wired_mspan_of(g_moqdata_blob_wire, cap), 8,
      wired_span_of(g_moqdata_blob, n));
}

static int moqdata_test_blob_wire_untouched(void) {
  for (usz i = 0; i < sizeof g_moqdata_blob_wire; i++) {
    if (g_moqdata_blob_wire[i] != 0xA5) {
      return 0;
    }
  }
  return 1;
}

/* Issue #312: all-or-nothing. Every cap below the framed length fails
 * leaving buf untouched; the exact length reproduces the reference. */
static void moqdata_test_blob_all_or_nothing_n(usz n) {
  usz total = moqdata_test_blob_build_sentinel(sizeof g_moqdata_blob_wire, n);
  CHECK(total > n);
  for (usz i = 0; i < total; i++) {
    g_moqdata_blob_back[i] = g_moqdata_blob_wire[i];
  }
  const usz caps[] = {total - 1, total - 2, total / 2, 3, 1, 0};
  for (usz k = 0; k < sizeof caps / sizeof caps[0]; k++) {
    CHECK(moqdata_test_blob_build_sentinel(caps[k], n) == 0);
    CHECK(moqdata_test_blob_wire_untouched());
  }
  CHECK(moqdata_test_blob_build_sentinel(total, n) == total);
  CHECK(ct_diffn(g_moqdata_blob_wire, g_moqdata_blob_back, total) == 0);
}

static void test_moqdata_blob_build_all_or_nothing(void) {
  moqdata_test_blob_all_or_nothing_n(2);
  moqdata_test_blob_all_or_nothing_n(127); /* 1/2-byte Length varint edge */
  moqdata_test_blob_all_or_nothing_n(128);
  moqdata_test_blob_all_or_nothing_n(MOQDATA_BLOB_CHUNK - 1);
  moqdata_test_blob_all_or_nothing_n(MOQDATA_BLOB_CHUNK + 1);
}

static void check_obj_take_rejects(const u8* in, usz n, u64 type) {
  moqdata_objseq seq = moqdata_objseq_of(type);
  moqdata_obj    o;
  usz            off = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(in, n), &off, &seq, &o) ==
      MOQDATA_INSUFFICIENT);
  CHECK(off == 0);
  CHECK(!seq.have_prev);
}

/* TEST: a Payload Length / Properties length whose addition to the cursor
 * wraps mod 2^64 (2^64-9 lands the cursor back on itself, 2^64-1 one byte
 * before) or that merely exceeds the buffer (2^62-1) is insufficient and
 * never moves the cursor (V-0838: the fuzz_moqt hang). */
static void test_moqdata_obj_take_len_wrap(void) {
  static const u8 wrap9[] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xf7, 0x00, 0x00};
  static const u8 max64[] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0x00, 0x00};
  static const u8 max62[] = {0x00, 0xff, 0x3f, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0x00, 0x00};
  /* type 0x10: the length is Payload Length; 0x11: Properties length */
  check_obj_take_rejects(wrap9, sizeof wrap9, 0x10);
  check_obj_take_rejects(wrap9, sizeof wrap9, 0x11);
  check_obj_take_rejects(max64, sizeof max64, 0x10);
  check_obj_take_rejects(max64, sizeof max64, 0x11);
  check_obj_take_rejects(max62, sizeof max62, 0x10);
  check_obj_take_rejects(max62, sizeof max62, 0x11);
}

/* Delta 0 then a length varint sized so the fields end at byte 4 of a
 * WIRED_SRVLOOP_WT_BUF_CAP buffer; the length claims the rest. */
static usz moqdata_test_put_len_head(u8* buf, usz n, u64 len) {
  usz at = 0;
  buf[0] = 0x00;
  at     = 1;
  CHECK(moqvi_put(wired_mspan_of(buf, n), &at, len));
  CHECK(at == 4);
  return at;
}

/* TEST: Payload Length exactly the remaining bytes decodes to the end;
 * one byte short of it is insufficient with the cursor untouched -- at the
 * production WT receive buffer size. */
static void test_moqdata_obj_take_payload_len_boundary(void) {
  static u8 buf[WIRED_SRVLOOP_WT_BUF_CAP];
  usz       hdr = moqdata_test_put_len_head(buf, sizeof buf, sizeof buf - 4);
  moqdata_objseq seq = moqdata_objseq_of(0x10);
  moqdata_obj    o;
  usz            off = 0;
  CHECK(
      moqdata_obj_take(wired_span_of(buf, sizeof buf), &off, &seq, &o) ==
      MOQDATA_OK);
  CHECK(off == sizeof buf);
  CHECK(o.payload.n == sizeof buf - hdr);
  check_obj_take_rejects(buf, sizeof buf - 1, 0x10);
}

/* TEST: Properties length exactly the remaining bytes is skipped to the
 * end (then the Payload Length is missing -> insufficient); one byte more
 * than the buffer is insufficient; two bytes less leaves room for the
 * empty-payload Object that follows -> OK. */
static void test_moqdata_obj_take_props_len_boundary(void) {
  static u8      buf[WIRED_SRVLOOP_WT_BUF_CAP];
  moqdata_objseq seq = moqdata_objseq_of(0x11);
  moqdata_obj    o;
  usz            off = 0;
  moqdata_test_put_len_head(buf, sizeof buf, sizeof buf - 4);
  check_obj_take_rejects(buf, sizeof buf, 0x11);
  check_obj_take_rejects(buf, sizeof buf - 1, 0x11);
  moqdata_test_put_len_head(buf, sizeof buf, sizeof buf - 6);
  buf[sizeof buf - 2] = 0x00; /* Payload Length 0 */
  buf[sizeof buf - 1] = 0x00; /* Status Normal */
  CHECK(
      moqdata_obj_take(wired_span_of(buf, sizeof buf), &off, &seq, &o) ==
      MOQDATA_OK);
  CHECK(off == sizeof buf);
  CHECK(o.payload.n == 0);
}

/* TEST (11.4.2): a SUBGROUP_HEADER with every field on the wire (Type
 * 0x14: explicit Subgroup ID and Publisher Priority) and an Object with a
 * payload each refuse a buffer that ends inside any field, writing
 * nothing. */
static void test_moqdata_put_cut_short(void) {
  u8             out[32];
  usz            full = 0;
  moqdata_subhdr h    = {0};
  wired_span     pay  = wired_span_of((const u8*)"hi", 2);
  h.type              = 0x14;
  h.track_alias       = 300;
  h.group_id          = 300;
  h.subgroup_id       = 300;
  h.priority          = 7;
  CHECK(
      moqdata_subhdr_put(wired_mspan_of(out, sizeof out), &full, &h) ==
      MOQDATA_OK);
  for (usz cap = 0; cap < full; cap++) {
    usz off = 0;
    CHECK(
        moqdata_subhdr_put(wired_mspan_of(out, cap), &off, &h) ==
        MOQDATA_INSUFFICIENT);
    CHECK(off == 0);
  }
  full = 0;
  CHECK(
      moqdata_obj_put(wired_mspan_of(out, sizeof out), &full, 300, pay) ==
      MOQDATA_OK);
  for (usz cap = 0; cap < full; cap++) {
    usz off = 0;
    CHECK(
        moqdata_obj_put(wired_mspan_of(out, cap), &off, 300, pay) ==
        MOQDATA_INSUFFICIENT);
    CHECK(off == 0);
  }
}

void test_moqdata(void) {
  test_moqdata_put_cut_short();
  test_moqdata_blob_build_roundtrip_at_boundaries();
  test_moqdata_blob_build_rejects_empty_and_short_buf();
  test_moqdata_blob_build_all_or_nothing();
  test_moqdata_classify_golden();
  test_moqdata_classify_truncated();
  test_moqdata_type_valid_golden();
  test_moqdata_type_bits_golden();
  test_moqdata_subhdr_take_basic();
  test_moqdata_subhdr_take_status_eog();
  test_moqdata_subhdr_take_mode2();
  test_moqdata_subhdr_take_mode1_resolve();
  test_moqdata_subhdr_take_bad_type();
  test_moqdata_subhdr_take_truncated();
  test_moqdata_subhdr_put_golden();
  test_moqdata_subhdr_put_errors();
  test_moqdata_obj_take_basic_stream();
  test_moqdata_obj_take_status_eog_stream();
  test_moqdata_obj_take_delta_chain();
  test_moqdata_obj_take_id_overflow();
  test_moqdata_obj_take_status_values();
  test_moqdata_obj_take_properties();
  test_moqdata_obj_take_truncated();
  test_moqdata_obj_take_len_wrap();
  test_moqdata_obj_take_payload_len_boundary();
  test_moqdata_obj_take_props_len_boundary();
  test_moqdata_obj_put();
  test_moqdata_blob_build_golden();
  test_moqdata_put_path_status_eog_golden();
}
