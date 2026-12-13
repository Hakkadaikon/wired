#include "transport/qmux/tp/qxtp.h"

#include "common/bytes/util/bytes.h"
#include "common/bytes/varint/varint.h"
#include "test.h"
#include "tls/ext/tparam/tparam.h"
#include "transport/qmux/frame/qxfr.h"
#include "transport/qmux/rec/qxrec.h"

/* QX_TRANSPORT_PARAMETERS (draft-ietf-quic-qmux-02 4.2, 5.1, 5.2) and
 * QX_PING (4.3); RFC 9000 7.4 (duplicates), 4.6 (2^60 stream limit). */

static const u8 qxtpt_tp_type[8] = {0xff, 0x51, 0x53, 0x30,
                                    0x0d, 0x0a, 0x0d, 0x0a};

/* MoQT-over-QMux values (plan Global Constraints) + full extensions. */
static qxtp qxtpt_full(void) {
  qxtp tp = {
      .max_idle_timeout_ms                 = 30000,
      .initial_max_data                    = 1048576,
      .initial_max_stream_data_bidi_local  = 262144,
      .initial_max_stream_data_bidi_remote = 262144,
      .initial_max_stream_data_uni         = 262144,
      .initial_max_streams_bidi            = 100,
      .initial_max_streams_uni             = 100,
      .max_record_size                     = QXREC_MAX,
      .max_datagram_frame_size             = QXREC_MAX,
      .reset_stream_at                     = 1,
  };
  return tp;
}

static int qxtpt_same(const qxtp* a, const qxtp* b) {
  return a->max_idle_timeout_ms == b->max_idle_timeout_ms &&
         a->initial_max_data == b->initial_max_data &&
         a->initial_max_stream_data_bidi_local ==
             b->initial_max_stream_data_bidi_local &&
         a->initial_max_stream_data_bidi_remote ==
             b->initial_max_stream_data_bidi_remote &&
         a->initial_max_stream_data_uni == b->initial_max_stream_data_uni &&
         a->initial_max_streams_bidi == b->initial_max_streams_bidi &&
         a->initial_max_streams_uni == b->initial_max_streams_uni &&
         a->max_record_size == b->max_record_size &&
         a->max_datagram_frame_size == b->max_datagram_frame_size &&
         a->reset_stream_at == b->reset_stream_at;
}

/* Strip the frame header from buf[0..n): the Transport Parameters field,
 * or an empty span when the type or Length is wrong. */
static wired_span qxtpt_params(const u8* buf, usz n) {
  usz off = 8;
  u64 len = 0;
  if (n < 8 ||
      !bytes_span_eq(wired_span_of(buf, 8), wired_span_of(qxtpt_tp_type, 8))) {
    return wired_span_of(0, 0);
  }
  if (!varint_take(wired_span_of(buf, n), &off, &len) || len != n - off) {
    return wired_span_of(0, 0);
  }
  return wired_span_of(buf + off, n - off);
}

/* qxtp_take over one integer-valued parameter. */
static u64 qxtpt_take1(u64 id, u64 v, qxtp* tp) {
  u8         b[32];
  wired_obuf o = obuf_of(b, sizeof b);
  o.len        = tparam_put_int(&o, id, v);
  return qxtp_take(wired_span_of(b, o.len), tp);
}

static void test_qxtp_roundtrip(void) {
  u8         buf[128];
  wired_obuf o   = obuf_of(buf, sizeof buf);
  qxtp       in  = qxtpt_full();
  qxtp       got = {0};
  usz        n   = qxtp_put_frame(&o, &in);
  CHECK(n != 0 && n == o.len);
  CHECK(qxtp_take(qxtpt_params(buf, n), &got) == 0);
  CHECK(qxtpt_same(&in, &got));
}

/* Extensions off: 0x20 and 0x1d are omitted and read back as absent. */
static void test_qxtp_roundtrip_no_ext(void) {
  u8         buf[128];
  wired_obuf o               = obuf_of(buf, sizeof buf);
  qxtp       in              = qxtpt_full();
  qxtp       got             = {0};
  usz        full            = 0;
  in.max_datagram_frame_size = 0;
  in.reset_stream_at         = 0;
  full                       = qxtp_put_frame(&o, &in);
  CHECK(qxtp_take(qxtpt_params(buf, full), &got) == 0);
  CHECK(qxtpt_same(&in, &got));
  o  = obuf_of(buf, sizeof buf);
  in = qxtpt_full();
  /* 0x20: id 1 + len 1 + 2-byte 16382; 0x1d: id 1 + len 1. */
  CHECK(qxtp_put_frame(&o, &in) == full + 4 + 2);
}

static void test_qxtp_frame_prefix(void) {
  u8         buf[128];
  wired_obuf o  = obuf_of(buf, sizeof buf);
  qxtp       in = qxtpt_full();
  usz        n  = qxtp_put_frame(&o, &in);
  CHECK(bytes_span_eq(wired_span_of(buf, 8), wired_span_of(qxtpt_tp_type, 8)));
  CHECK(qxtpt_params(buf, n).n != 0);
}

static void test_qxtp_put_no_room(void) {
  u8         buf[128];
  qxtp       in = qxtpt_full();
  wired_obuf o  = obuf_of(buf, 20);
  CHECK(qxtp_put_frame(&o, &in) == 0);
  CHECK(o.len == 0);
}

/* 0x0571c59429cd0845 < 2^62: 8-byte form, top byte 0x05 | 0xc0 = 0xc5;
 * value 16382 = 0x3ffe: 2-byte form 7f fe, so Length = 02. */
static void test_qxtp_max_record_id_on_wire(void) {
  static const u8 want[11] = {0xc5, 0x71, 0xc5, 0x94, 0x29, 0xcd,
                              0x08, 0x45, 0x02, 0x7f, 0xfe};
  u8              buf[128];
  wired_obuf      o     = obuf_of(buf, sizeof buf);
  qxtp            in    = qxtpt_full();
  usz             n     = qxtp_put_frame(&o, &in);
  int             found = 0;
  for (usz i = 0; i + 11 <= n; i++) {
    found |= bytes_span_eq(wired_span_of(buf + i, 11), wired_span_of(want, 11));
  }
  CHECK(found);
}

static void test_qxtp_forbidden_params(void) {
  static const u64 ids[] = {0x00, 0x02, 0x03, 0x0a, 0x0b,
                            0x0c, 0x0d, 0x0e, 0x0f, 0x10};
  qxtp             tp;
  for (usz i = 0; i < sizeof ids / sizeof ids[0]; i++) {
    CHECK(qxtpt_take1(ids[i], 0, &tp) == 0x08);
  }
}

/* Our own limits are refused on send, as on receipt (5.2; RFC 9000 4.6). */
static usz qxtpt_put_len(const qxtp* in) {
  static u8  buf[128];
  wired_obuf o = obuf_of(buf, sizeof buf);
  return qxtp_put_frame(&o, in);
}

static void test_qxtp_put_refuses_invalid(void) {
  qxtp in = qxtpt_full();
  CHECK(qxtpt_put_len(&in) != 0);
  in.max_record_size = QXREC_DEFAULT_SIZE - 1;
  CHECK(qxtpt_put_len(&in) == 0);
  in                          = qxtpt_full();
  in.initial_max_streams_bidi = (1ULL << 60) + 1;
  CHECK(qxtpt_put_len(&in) == 0);
  in                         = qxtpt_full();
  in.initial_max_streams_uni = (1ULL << 60) + 1;
  CHECK(qxtpt_put_len(&in) == 0);
}

/* 40 distinct unknown ids (2-byte 0x40..0x67, empty values) are all
 * ignored: no cap on unknown parameters (RFC 9000 7.4.2). */
static void test_qxtp_many_unknown_ignored(void) {
  u8   p[40 * 3];
  qxtp tp;
  for (usz i = 0; i < 40; i++) {
    p[3 * i]     = 0x40;
    p[3 * i + 1] = (u8)(0x40 + i);
    p[3 * i + 2] = 0x00;
  }
  CHECK(qxtp_take(wired_span_of(p, sizeof p), &tp) == 0);
}

/* Duplicates of ids QMux acts on are rejected (RFC 9000 7.4). */
static void test_qxtp_duplicate_known_ext(void) {
  static const u8 rsa[] = {0x1d, 0x00, 0x1d, 0x00};
  static const u8 rec[] = {0xc5, 0x71, 0xc5, 0x94, 0x29, 0xcd, 0x08, 0x45,
                           0x02, 0x7f, 0xfe, 0xc5, 0x71, 0xc5, 0x94, 0x29,
                           0xcd, 0x08, 0x45, 0x02, 0x7f, 0xfe};
  qxtp            tp;
  CHECK(qxtp_take(wired_span_of(rsa, sizeof rsa), &tp) == 0x08);
  CHECK(qxtp_take(wired_span_of(rec, sizeof rec), &tp) == 0x08);
}

static void test_qxtp_duplicate_param(void) {
  static const u8 p[] = {0x04, 0x01, 0x05, 0x04, 0x01, 0x06};
  qxtp            tp;
  CHECK(qxtp_take(wired_span_of(p, sizeof p), &tp) == 0x08);
}

static void test_qxtp_record_size_below_min(void) {
  qxtp tp;
  CHECK(qxtpt_take1(QXTP_ID_MAX_RECORD, 16381, &tp) == 0x08);
  CHECK(qxtpt_take1(QXTP_ID_MAX_RECORD, 16382, &tp) == 0);
  CHECK(tp.max_record_size == 16382);
  CHECK(qxtpt_take1(QXTP_ID_MAX_RECORD, 65535, &tp) == 0);
  CHECK(tp.max_record_size == 65535);
  CHECK(qxtp_take(wired_span_of(0, 0), &tp) == 0);
  CHECK(tp.max_record_size == QXREC_DEFAULT_SIZE);
}

static void test_qxtp_reset_stream_at_nonempty(void) {
  static const u8 bad[] = {0x1d, 0x01, 0x00};
  static const u8 ok[]  = {0x1d, 0x00};
  qxtp            tp;
  CHECK(qxtp_take(wired_span_of(bad, sizeof bad), &tp) == 0x08);
  CHECK(qxtp_take(wired_span_of(ok, sizeof ok), &tp) == 0);
  CHECK(tp.reset_stream_at == 1);
}

static void test_qxtp_streams_over_2p60(void) {
  const u64 lim = 1ULL << 60;
  qxtp      tp;
  CHECK(qxtpt_take1(TP_INITIAL_MAX_STREAMS_BIDI, lim + 1, &tp) == 0x08);
  CHECK(qxtpt_take1(TP_INITIAL_MAX_STREAMS_UNI, lim + 1, &tp) == 0x08);
  CHECK(qxtpt_take1(TP_INITIAL_MAX_STREAMS_BIDI, lim, &tp) == 0);
  CHECK(tp.initial_max_streams_bidi == lim);
  CHECK(qxtpt_take1(TP_INITIAL_MAX_STREAMS_UNI, lim, &tp) == 0);
  CHECK(tp.initial_max_streams_uni == lim);
}

static void test_qxtp_bad_varint_len(void) {
  static const u8 longer[]  = {0x04, 0x02, 0x05, 0x00}; /* 1-byte varint */
  static const u8 empty[]   = {0x04, 0x00};
  static const u8 overrun[] = {0x04, 0x05, 0x01};
  static const u8 cut_id[]  = {0x40};
  qxtp            tp;
  CHECK(qxtp_take(wired_span_of(longer, sizeof longer), &tp) == 0x08);
  CHECK(qxtp_take(wired_span_of(empty, sizeof empty), &tp) == 0x08);
  CHECK(qxtp_take(wired_span_of(overrun, sizeof overrun), &tp) == 0x08);
  CHECK(qxtp_take(wired_span_of(cut_id, sizeof cut_id), &tp) == 0x08);
}

/* 27 = 31*0+27 (reserved, RFC 9000 18.1); 0x11 and 0x2ab2 unknown. */
static void test_qxtp_reserved_and_unknown_ignored(void) {
  static const u8 p[] = {0x1b, 0x01, 0x07, 0x11, 0x02,
                         0xab, 0xcd, 0x6a, 0xb2, 0x00};
  qxtp            tp;
  CHECK(qxtp_take(wired_span_of(p, sizeof p), &tp) == 0);
  CHECK(tp.initial_max_data == 0 && tp.max_record_size == QXREC_DEFAULT_SIZE);
}

static void test_qxtp_absent_defaults(void) {
  qxtp want = {.max_record_size = QXREC_DEFAULT_SIZE};
  qxtp tp   = qxtpt_full();
  CHECK(qxtp_take(wired_span_of(0, 0), &tp) == 0);
  CHECK(qxtpt_same(&tp, &want));
}

static void qxtpt_ping_rt(int response, u64 seq, usz want_len) {
  u8         buf[32];
  wired_obuf o   = obuf_of(buf, sizeof buf);
  usz        off = 0;
  int        r   = -1;
  u64        s   = 0;
  CHECK(qxping_put(&o, response, seq) == want_len && o.len == want_len);
  CHECK(buf[7] == (response ? 0xbe : 0xbd));
  CHECK(qxping_get(wired_span_of(buf, o.len), &off, &r, &s) == 1);
  CHECK(off == want_len && r == response && s == seq);
  off = 0;
  CHECK(qxping_get(wired_span_of(buf, o.len - 1), &off, &r, &s) == 0);
  CHECK(off == 0);
}

static void test_qxping_roundtrip(void) {
  static const u8 tp_type[9] = {0xff, 0x51, 0x53, 0x30, 0x0d,
                                0x0a, 0x0d, 0x0a, 0x00};
  u8              buf[8];
  wired_obuf      o   = obuf_of(buf, sizeof buf);
  usz             off = 0;
  int             r   = 0;
  u64             s   = 0;
  qxtpt_ping_rt(0, 5, 9);
  qxtpt_ping_rt(1, VARINT_MAX, 16);
  CHECK(qxping_put(&o, 0, 5) == 0);
  o = obuf_of(buf, sizeof buf);
  CHECK(qxping_put(&o, 0, VARINT_MAX + 1) == 0);
  CHECK(qxping_get(wired_span_of(tp_type, 9), &off, &r, &s) == 0);
}

void test_qxtp(void) {
  test_qxtp_roundtrip();
  test_qxtp_roundtrip_no_ext();
  test_qxtp_frame_prefix();
  test_qxtp_put_no_room();
  test_qxtp_max_record_id_on_wire();
  test_qxtp_forbidden_params();
  test_qxtp_duplicate_param();
  test_qxtp_put_refuses_invalid();
  test_qxtp_many_unknown_ignored();
  test_qxtp_duplicate_known_ext();
  test_qxtp_record_size_below_min();
  test_qxtp_reset_stream_at_nonempty();
  test_qxtp_streams_over_2p60();
  test_qxtp_bad_varint_len();
  test_qxtp_reserved_and_unknown_ignored();
  test_qxtp_absent_defaults();
  test_qxping_roundtrip();
}
