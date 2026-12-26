#include "transport/qmux/frame/qxfr.h"

#include "common/bytes/varint/varint.h"
#include "test.h"

/* QMux frame-type rules: draft-ietf-quic-qmux-02 4 (permitted and
 * prohibited QUIC v1 frames), 4.2/4.3 and 13.1 (QMux codepoints), 9.1/9.2
 * (extension frames gated on negotiation), RFC 9000 12.4 (minimal type). */

static const qxfr_ext qxfrt_none = {0, 0};
static const qxfr_ext qxfrt_all  = {1, 1};
static const qxfr_ext qxfrt_dg   = {1, 0};
static const qxfr_ext qxfrt_rsa  = {0, 1};

/* Encode t minimally at offset 1 of a record and classify it. */
static qxfr_class qxfrt_class(u64 t, const qxfr_ext* e) {
  u8         rec[9] = {0};
  u64        got    = 0;
  usz        len    = 0;
  usz        n      = varint_encode(rec + 1, t);
  qxfr_class k      = qxfr_type(wired_span_of(rec, 1 + n), 1, e, &got, &len);
  return got == t && len == n ? k : QXFR_TRUNC;
}

static int qxfrt_wire_is(u64 t, const u8 want[8]) {
  u8  w[8];
  usz i = 0;
  if (varint_encode(w, t) != 8) {
    return 0;
  }
  while (i < 8 && w[i] == want[i]) {
    i++;
  }
  return i == 8;
}

static void test_qxfr_codepoints_on_wire(void) {
  static const u8 tp[8]   = {0xff, 0x51, 0x53, 0x30, 0x0d, 0x0a, 0x0d, 0x0a};
  static const u8 req[8]  = {0xf4, 0x8c, 0x67, 0x52, 0x9e, 0xf8, 0xc7, 0xbd};
  static const u8 resp[8] = {0xf4, 0x8c, 0x67, 0x52, 0x9e, 0xf8, 0xc7, 0xbe};
  CHECK(qxfrt_wire_is(QXFR_TYPE_TP, tp));
  CHECK(qxfrt_wire_is(QXFR_TYPE_PING_REQ, req));
  CHECK(qxfrt_wire_is(QXFR_TYPE_PING_RESP, resp));
}

static void test_qxfr_forbidden_types(void) {
  static const u8 t[] = {0x01, 0x02, 0x03, 0x06, 0x07,
                         0x18, 0x19, 0x1a, 0x1b, 0x1e};
  for (usz i = 0; i < sizeof(t); i++) {
    CHECK(qxfrt_class(t[i], &qxfrt_all) == QXFR_FORBIDDEN);
  }
  CHECK(qxfr_error(QXFR_FORBIDDEN) == 0x07);
}

static void test_qxfr_permitted(void) {
  static const u64 t[] = {
      0x00,
      0x04,
      0x05,
      0x1c,
      0x1d,
      QXFR_TYPE_TP,
      QXFR_TYPE_PING_REQ,
      QXFR_TYPE_PING_RESP};
  for (usz i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    CHECK(qxfrt_class(t[i], &qxfrt_none) == QXFR_OK);
  }
  for (u64 s = 0x08; s <= 0x17; s++) {
    CHECK(qxfrt_class(s, &qxfrt_none) == QXFR_OK);
  }
  CHECK(qxfr_error(QXFR_OK) == 0);
}

static void test_qxfr_ext_gated(void) {
  CHECK(qxfrt_class(0x30, &qxfrt_none) == QXFR_UNNEG_DGRAM);
  CHECK(qxfrt_class(0x31, &qxfrt_none) == QXFR_UNNEG_DGRAM);
  CHECK(qxfrt_class(0x24, &qxfrt_none) == QXFR_UNKNOWN);
  CHECK(qxfrt_class(0x30, &qxfrt_all) == QXFR_OK);
  CHECK(qxfrt_class(0x31, &qxfrt_all) == QXFR_OK);
  CHECK(qxfrt_class(0x24, &qxfrt_all) == QXFR_OK);
  CHECK(qxfr_error(QXFR_UNNEG_DGRAM) == 0x0a);
  CHECK(qxfr_error(QXFR_UNKNOWN) == 0x07);
}

static void test_qxfr_nonminimal_type(void) {
  static const u8 rec[2] = {0x40, 0x08};
  u64             t      = 0;
  usz             len    = 0;
  CHECK(
      qxfr_type(wired_span_of(rec, 2), 0, &qxfrt_all, &t, &len) ==
      QXFR_NONMINIMAL);
  CHECK(t == 0x08 && len == 2);
  CHECK(qxfr_error(QXFR_NONMINIMAL) == 0x0a);
  CHECK(qxfrt_class(0x21, &qxfrt_all) == QXFR_UNKNOWN);
}

/* A record ending inside the type varint, or at the offset itself. */
static void test_qxfr_truncated_type(void) {
  static const u8 rec[2] = {0x00, 0x40};
  u64             t      = 0;
  usz             len    = 0;
  CHECK(
      qxfr_type(wired_span_of(rec, 2), 1, &qxfrt_all, &t, &len) == QXFR_TRUNC);
  CHECK(
      qxfr_type(wired_span_of(rec, 2), 2, &qxfrt_all, &t, &len) == QXFR_TRUNC);
  CHECK(qxfr_error(QXFR_TRUNC) == 0x07);
}

/* Each gate opens only its own frame: swapped fields fail here. */
static void test_qxfr_ext_gated_separately(void) {
  CHECK(qxfrt_class(0x30, &qxfrt_dg) == QXFR_OK);
  CHECK(qxfrt_class(0x31, &qxfrt_dg) == QXFR_OK);
  CHECK(qxfrt_class(0x24, &qxfrt_dg) == QXFR_UNKNOWN);
  CHECK(qxfrt_class(0x24, &qxfrt_rsa) == QXFR_OK);
  CHECK(qxfrt_class(0x30, &qxfrt_rsa) == QXFR_UNNEG_DGRAM);
  CHECK(qxfrt_class(0x31, &qxfrt_rsa) == QXFR_UNNEG_DGRAM);
}

static void test_qxfr_error_out_of_range(void) {
  CHECK(qxfr_error((qxfr_class)99) == 0x07);
}

/* draft-ietf-quic-qmux-02 4: the frames of RFC 10069 are not among the QMux
 * frames, whatever is negotiated. */
static void test_qxfr_mp_unknown(void) {
  CHECK(qxfrt_class(0x3e, &qxfrt_all) == QXFR_UNKNOWN);
  CHECK(qxfrt_class(0x3f, &qxfrt_all) == QXFR_UNKNOWN);
  for (u64 t = 0x3e75; t <= 0x3e7c; t++) {
    CHECK(qxfrt_class(t, &qxfrt_all) == QXFR_UNKNOWN);
  }
}

void test_qxfr(void) {
  test_qxfr_mp_unknown();
  test_qxfr_codepoints_on_wire();
  test_qxfr_forbidden_types();
  test_qxfr_permitted();
  test_qxfr_ext_gated();
  test_qxfr_nonminimal_type();
  test_qxfr_truncated_type();
  test_qxfr_ext_gated_separately();
  test_qxfr_error_out_of_range();
}
