#include "transport/qmux/conn/qxconn.h"

#include "common/bytes/text/utf8.h"
#include "common/diag/error/error.h"
#include "qxconn_fixture.h"
#include "test.h"

/* QMux connection lifecycle: draft-ietf-quic-qmux-02 4.2 (first frame),
 * 4.3 (QX_PING), 7.1-7.4 (idle timeout, close, reset), 12.2 (monitor);
 * RFC 9000 10.1 (idle timeout), 19.19 (CONNECTION_CLOSE). */

static const u8 qxcnt_tp_type[8] = {0xff, 0x51, 0x53, 0x30,
                                    0x0d, 0x0a, 0x0d, 0x0a};

static qxconn   qxcnt_c;
static qxct_log qxcnt_log;
static u8       qxcnt_buf[QXREC_BUF];
static u8       qxcnt_in[QXREC_BUF];

static wired_obuf qxcnt_out(void) {
  return obuf_of(qxcnt_buf, sizeof qxcnt_buf);
}

/* Fresh connection advertising local_idle, started at now 0, 10 s TP
 * timeout; the start record is discarded. */
static void qxcnt_new(u64 local_idle) {
  qxtp       tp = qxct_tp(local_idle);
  wired_obuf o  = qxcnt_out();
  qxcnt_log     = (qxct_log){0};
  qxconn_init(&qxcnt_c, 1, &tp, &qxct_ev, &qxcnt_log, 0, 10000);
  qxconn_start(&qxcnt_c, &o);
}

/* Build in qxcnt_in: pre bytes, then the peer TP frame with peer_idle. */
static wired_span qxcnt_tp_rec(const u8* pre, usz pre_n, u64 peer_idle) {
  qxtp       tp = qxct_tp(peer_idle);
  wired_obuf o  = obuf_of(qxcnt_in, sizeof qxcnt_in);
  bytes_memcpy(qxcnt_in, pre, pre_n);
  o.len = pre_n;
  qxtp_put_frame(&o, &tp);
  return wired_span_of(qxcnt_in, o.len);
}

/* Fresh connection that has accepted the peer's TP at now 0. */
static void qxcnt_open(u64 local_idle, u64 peer_idle) {
  wired_obuf o = qxcnt_out();
  qxcnt_new(local_idle);
  qxconn_on_record(&qxcnt_c, qxcnt_tp_rec(0, 0, peer_idle), &o, 0);
}

/* out holds exactly one transport CONNECTION_CLOSE with code and type. */
static int qxcnt_closed_with(const wired_obuf* out, u64 code, u64 type) {
  conn_close_frame f = {0};
  return qxct_close_of(out, &f) && !f.is_app && f.error_code == code &&
         f.frame_type == type && qxcnt_log.cause == QXCONN_CAUSE_ERROR;
}

/* One record of QX_PING frames, each response?resp:req with seqs[i]. */
static wired_span qxcnt_pings(int resp, const u64* seqs, usz n) {
  wired_obuf o = obuf_of(qxcnt_in, sizeof qxcnt_in);
  for (usz i = 0; i < n; i++) {
    qxping_put(&o, resp, seqs[i]);
  }
  return wired_span_of(qxcnt_in, o.len);
}

/* out holds one record carrying one QX_PING: response?, seq. */
static int qxcnt_ping_out(const wired_obuf* out, int* resp, u64* seq) {
  usz        off = 0;
  usz        p   = 0;
  wired_span fr  = qxct_rec(out, &off);
  return off == out->len && qxping_get(fr, &p, resp, seq) && p == fr.n;
}

static void test_qxconn_start_emits_tp_first(void) {
  qxtp       tp  = qxct_tp(30000);
  wired_obuf o   = qxcnt_out();
  usz        off = 0;
  wired_span fr;
  qxconn_init(&qxcnt_c, 1, &tp, &qxct_ev, &qxcnt_log, 0, 10000);
  CHECK(qxconn_start(&qxcnt_c, &o) == 1);
  fr = qxct_rec(&o, &off);
  CHECK(off == o.len && fr.n > 8);
  CHECK(bytes_span_eq(wired_span_of(fr.p, 8), wired_span_of(qxcnt_tp_type, 8)));
  CHECK(qxconn_start(&qxcnt_c, &o) == 0 && off == o.len);
  CHECK(qxconn_state(&qxcnt_c) == QXCONN_ST_WAIT_TP);
}

static void test_qxconn_first_frame_not_tp_closes(void) {
  static const u8 pad[1] = {0x00};
  wired_obuf      o      = qxcnt_out();
  qxcnt_new(30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_tp_rec(pad, 1, 0), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, 0x00));
  CHECK(qxcnt_log.ready == 0 && qxcnt_log.closes == 1);
  CHECK(qxconn_state(&qxcnt_c) == QXCONN_ST_CLOSING);
}

static void test_qxconn_second_tp_closes_pv(void) {
  wired_obuf o = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxcnt_log.ready == 1 && qxconn_state(&qxcnt_c) == QXCONN_ST_OPEN);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_tp_rec(0, 0, 0), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_TP));
}

static void test_qxconn_tp_len_past_record_fee(void) {
  wired_obuf o  = qxcnt_out();
  wired_span tp = qxcnt_tp_rec(0, 0, 0);
  qxcnt_new(30000);
  tp.n--;
  CHECK(qxconn_on_record(&qxcnt_c, tp, &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, QXFR_TYPE_TP));
  CHECK(qxcnt_log.ready == 0);
}

static void test_qxconn_tp_bad_params_tpe(void) {
  /* Length 2 with a truncated parameter: id 0x01, length 5. */
  static const u8 bad[11] = {0xff, 0x51, 0x53, 0x30, 0x0d, 0x0a,
                             0x0d, 0x0a, 0x02, 0x01, 0x05};
  wired_obuf      o       = qxcnt_out();
  qxcnt_new(30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(bad, 11), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_TRANSPORT_PARAMETER_ERROR, QXFR_TYPE_TP));
}

static void test_qxconn_tp_timeout_pv(void) {
  wired_obuf o = qxcnt_out();
  qxcnt_new(30000);
  CHECK(qxconn_tick(&qxcnt_c, &o, 9999) == 1 && o.len == 0);
  CHECK(qxconn_tick(&qxcnt_c, &o, 10000) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, 0));
}

static void test_qxconn_ping_echo(void) {
  static const u64 s[1] = {5};
  wired_obuf       o    = qxcnt_out();
  int              resp = 0;
  u64              seq  = 0;
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s, 1), &o, 1) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 1 && seq == 5);
}

/* 4.3: a response that did not fit in out stays due for the next tick. */
static void test_qxconn_ping_answer_retried_on_tick(void) {
  static const u64 s[1] = {5};
  wired_obuf       o    = obuf_of(qxcnt_buf, 0);
  int              resp = 0;
  u64              seq  = 0;
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s, 1), &o, 1) == 1);
  CHECK(o.len == 0);
  o = qxcnt_out();
  CHECK(qxconn_tick(&qxcnt_c, &o, 2) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 1 && seq == 5);
  o = qxcnt_out();
  CHECK(qxconn_tick(&qxcnt_c, &o, 3) == 1 && o.len == 0);
}

static void test_qxconn_ping_coalesce(void) {
  static const u64 s[3] = {1, 2, 3};
  wired_obuf       o    = qxcnt_out();
  int              resp = 0;
  u64              seq  = 0;
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s, 3), &o, 1) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 1 && seq == 3);
}

static void test_qxconn_ping_resp_unsolicited_pv(void) {
  static const u64 s[1] = {0};
  wired_obuf       o    = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(1, s, 1), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_PING_RESP));
}

static void test_qxconn_ping_resp_above_sent_pv(void) {
  static const u64 ok[1]  = {0};
  static const u64 bad[1] = {1};
  wired_obuf       o      = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_ping(&qxcnt_c, &o) == 1);
  o.len = 0;
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(1, ok, 1), &o, 1) == 1);
  CHECK(o.len == 0);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(1, bad, 1), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_PING_RESP));
}

static void test_qxconn_ping_req_nonincreasing_pv(void) {
  static const u64 s[2] = {5, 5};
  wired_obuf       o    = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s, 1), &o, 1) == 1);
  o.len = 0;
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s + 1, 1), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_PING_REQ));
}

static void test_qxconn_ping_seq_increasing(void) {
  wired_obuf o    = qxcnt_out();
  int        resp = 1;
  u64        seq  = 9;
  CHECK(qxconn_ping(&qxcnt_c, &o) == 0); /* closed connection from above */
  qxcnt_open(30000, 30000);
  CHECK(qxconn_ping(&qxcnt_c, &o) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 0 && seq == 0);
  o.len = 0;
  CHECK(qxconn_ping(&qxcnt_c, &o) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 0 && seq == 1);
}

static void test_qxconn_idle_min_of_both(void) {
  qxcnt_open(30000, 10000);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 10000);
  qxcnt_open(10000, 30000);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 10000);
  qxcnt_open(30000, 0);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 30000);
  qxcnt_open(0, 30000);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 30000);
  qxcnt_open(0, 0);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 0);
}

static void test_qxconn_idle_restart_on_record_and_write(void) {
  static const u64 t = 1000;
  wired_obuf       o = qxcnt_out();
  qxcnt_new(10000);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_tp_rec(0, 0, 0), &o, t) == 1);
  o.len = 0;
  qxconn_on_written(&qxcnt_c, t + 9000);
  CHECK(qxconn_tick(&qxcnt_c, &o, t + 15000) == 1 && qxcnt_log.closes == 0);
  CHECK(qxconn_tick(&qxcnt_c, &o, t + 19000) == 1 && qxcnt_log.closes == 0);
  CHECK(qxconn_tick(&qxcnt_c, &o, t + 19001) == 0 && o.len == 0);
  CHECK(qxcnt_log.closes == 1 && qxcnt_log.cause == QXCONN_CAUSE_IDLE);
  CHECK(qxconn_state(&qxcnt_c) == QXCONN_ST_CLOSED);
}

static void test_qxconn_idle_none_never_fires(void) {
  wired_obuf o = qxcnt_out();
  qxcnt_open(0, 0);
  CHECK(qxconn_tick(&qxcnt_c, &o, 1000000000) == 1 && qxcnt_log.closes == 0);
}

static void test_qxconn_close_app_code(void) {
  static const u64 s[1] = {1};
  wired_obuf       o    = qxcnt_out();
  conn_close_frame f    = {0};
  qxcnt_open(30000, 30000);
  CHECK(qxconn_close(&qxcnt_c, 2, wired_span_of((const u8*)"bye", 3), &o));
  CHECK(qxct_close_of(&o, &f) && f.is_app && f.error_code == 2);
  CHECK(
      f.reason_len == 3 &&
      bytes_span_eq(
          wired_span_of(f.reason, 3), wired_span_of((const u8*)"bye", 3)));
  CHECK(qxcnt_log.closes == 1 && qxcnt_log.cause == QXCONN_CAUSE_LOCAL);
  o.len = 0;
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_pings(0, s, 1), &o, 1) == 0);
  CHECK(o.len == 0 && qxcnt_log.closes == 1 && qxcnt_log.other == 0);
  CHECK(qxconn_close(&qxcnt_c, 2, wired_span_of(0, 0), &o) == 0 && o.len == 0);
}

static void test_qxconn_peer_close_answered_once(void) {
  static const u8  cc[6] = {0x1d, 0x07, 0x02, 'n', 'o', 0x00};
  wired_obuf       o     = qxcnt_out();
  conn_close_frame f     = {0};
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(cc, 5), &o, 1) == 0);
  CHECK(qxct_close_of(&o, &f) && f.error_code == ERR_NO_ERROR);
  CHECK(qxcnt_log.closes == 1 && qxcnt_log.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxcnt_log.code == 7 && qxcnt_log.reason_n == 2);
  o.len = 0;
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(cc, 5), &o, 2) == 0);
  CHECK(o.len == 0 && qxcnt_log.closes == 1);
}

static void test_qxconn_peer_close_truncated_fee(void) {
  static const u8 cc[3] = {0x1d, 0x07, 0x02};
  wired_obuf      o     = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(cc, 3), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, 0x1d));
}

static void test_qxconn_abort_no_output(void) {
  wired_obuf o = qxcnt_out();
  qxcnt_open(30000, 30000);
  qxconn_abort(&qxcnt_c, QXCONN_CAUSE_ABRUPT);
  CHECK(qxconn_state(&qxcnt_c) == QXCONN_ST_CLOSED);
  CHECK(qxcnt_log.closes == 1 && qxcnt_log.cause == QXCONN_CAUSE_ABRUPT);
  CHECK(qxconn_tick(&qxcnt_c, &o, 100000) == 0 && o.len == 0);
  qxconn_abort(&qxcnt_c, QXCONN_CAUSE_ABRUPT);
  CHECK(qxcnt_log.closes == 1);
}

static void test_qxconn_monitor_small_records_closes(void) {
  static const u8 pad[1] = {0x00};
  wired_obuf      o      = qxcnt_out();
  int             open   = 1;
  qxcnt_open(30000, 30000);
  for (int i = 0; i < QXMON_SMALL_REC_PER_S; i++) {
    open &= qxconn_on_record(&qxcnt_c, wired_span_of(pad, 1), &o, 500);
  }
  CHECK(open == 1 && o.len == 0);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(pad, 1), &o, 999) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_PROTOCOL_VIOLATION, 0));
}

static void test_qxconn_forbidden_frame_fee(void) {
  static const u8 ack[1] = {0x02};
  wired_obuf      o      = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(ack, 1), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, 0x02));
}

static void test_qxconn_ws_padding_before_tp_ok(void) {
  static const u8 pad[2] = {0x00, 0x00};
  wired_obuf      o      = qxcnt_out();
  qxcnt_new(30000);
  qxconn_set_ws(&qxcnt_c);
  CHECK(qxconn_on_record(&qxcnt_c, qxcnt_tp_rec(pad, 2, 0), &o, 1) == 1);
  CHECK(o.len == 0 && qxcnt_log.ready == 1);
  CHECK(qxconn_state(&qxcnt_c) == QXCONN_ST_OPEN);
}

static void test_qxconn_pump_two_ends(void) {
  static qxconn b;
  static u8     bb[QXREC_BUF];
  qxct_log      lb  = {0};
  qxtp          tp  = qxct_tp(20000);
  wired_obuf    oa  = qxcnt_out();
  wired_obuf    ob  = obuf_of(bb, sizeof bb);
  wired_obuf    nil = obuf_of(bb, 0);
  qxcnt_new(30000);
  qxconn_init(&b, 0, &tp, &qxct_ev, &lb, 0, 10000);
  CHECK(qxconn_start(&b, &ob) && qxconn_start(&qxcnt_c, &oa) == 0);
  CHECK(qxct_pump(&ob, &qxcnt_c, &oa, 1) && qxcnt_log.ready == 1);
  CHECK(qxconn_idle_ms(&qxcnt_c) == 20000 && oa.len == 0);
  CHECK(qxconn_ping(&qxcnt_c, &oa) == 1);
  CHECK(qxct_pump(&oa, &b, &nil, 1) == 1 && lb.closes == 1);
}

/* Stub-handled frames (streams, flow control) are skipped by their own
 * length, so the frames after them in the record are still processed. */
static void test_qxconn_stub_frame_then_ping_answered(void) {
  /* STREAM (LEN) sid 0 "hi", then QX_PING request 5. */
  static const u8  st[5] = {0x0a, 0x00, 0x02, 'h', 'i'};
  static const u64 s[1]  = {5};
  wired_obuf       o     = qxcnt_out();
  wired_span       pg;
  int              resp = 0;
  u64              seq  = 0;
  u8               rec[32];
  qxcnt_open(30000, 30000);
  pg = qxcnt_pings(0, s, 1); /* after open: both build in qxcnt_in */
  bytes_memcpy(rec, st, 5);
  bytes_memcpy(rec + 5, pg.p, pg.n);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(rec, 5 + pg.n), &o, 1) == 1);
  CHECK(qxcnt_ping_out(&o, &resp, &seq) && resp == 1 && seq == 5);
}

static void test_qxconn_stub_frame_then_forbidden_fee(void) {
  static const u8 rec[6] = {0x0a, 0x00, 0x02, 'h', 'i', 0x02};
  wired_obuf      o      = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(rec, 6), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, 0x02));
}

static void test_qxconn_stub_frame_truncated_fee(void) {
  static const u8 rec[4] = {0x0a, 0x00, 0x05, 'h'};
  static const u8 md[1]  = {0x10}; /* MAX_DATA without its value */
  wired_obuf      o      = qxcnt_out();
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(rec, 4), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, 0x0a));
  o.len = 0;
  qxcnt_open(30000, 30000);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(md, 1), &o, 1) == 0);
  CHECK(qxcnt_closed_with(&o, ERR_FRAME_ENCODING_ERROR, 0x10));
}

/* STREAM without LEN runs to the record end (3.2): what follows is data. */
static void test_qxconn_stream_nolen_runs_to_end(void) {
  static const u64 s[1] = {5};
  wired_obuf       o    = qxcnt_out();
  wired_span       pg;
  u8               rec[32];
  qxcnt_open(30000, 30000);
  pg     = qxcnt_pings(0, s, 1);
  rec[0] = 0x08;
  rec[1] = 0x00;
  bytes_memcpy(rec + 2, pg.p, pg.n);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(rec, 2 + pg.n), &o, 1) == 1);
  CHECK(o.len == 0);
}

/* 4.2: nothing goes out before our own QX_TRANSPORT_PARAMETERS. */
static void test_qxconn_nothing_before_start(void) {
  static const u8 pad[1] = {0x00};
  qxtp            tp     = qxct_tp(30000);
  wired_obuf      o      = qxcnt_out();
  qxcnt_log              = (qxct_log){0};
  qxconn_init(&qxcnt_c, 1, &tp, &qxct_ev, &qxcnt_log, 0, 10000);
  CHECK(qxconn_close(&qxcnt_c, 2, wired_span_of(0, 0), &o) == 0 && o.len == 0);
  CHECK(qxconn_on_record(&qxcnt_c, wired_span_of(pad, 1), &o, 1) == 0);
  CHECK(o.len == 0 && qxcnt_log.cause == QXCONN_CAUSE_ERROR);
}

static void test_qxconn_tp_timeout_zero_none(void) {
  qxtp       tp = qxct_tp(30000);
  wired_obuf o  = qxcnt_out();
  qxcnt_log     = (qxct_log){0};
  qxconn_init(&qxcnt_c, 1, &tp, &qxct_ev, &qxcnt_log, 0, 0);
  CHECK(qxconn_start(&qxcnt_c, &o) == 1);
  o.len = 0;
  CHECK(qxconn_tick(&qxcnt_c, &o, 1000000000) == 1 && o.len == 0);
  CHECK(qxcnt_log.closes == 0);
}

static void test_qxconn_close_reason_truncated(void) {
  static u8        reason[300];
  wired_obuf       o = qxcnt_out();
  conn_close_frame f = {0};
  qxcnt_open(30000, 30000);
  CHECK(qxconn_close(&qxcnt_c, 2, wired_span_of(reason, sizeof reason), &o));
  CHECK(qxct_close_of(&o, &f) && f.reason_len == QXCONN_REASON_MAX);
}

/* RFC 9000 19.19: the reason is UTF-8; the cut must not split a character. */
static void test_qxconn_close_reason_utf8_boundary(void) {
  static u8        reason[QXCONN_REASON_MAX + 1];
  wired_obuf       o = qxcnt_out();
  conn_close_frame f = {0};
  for (usz i = 0; i < QXCONN_REASON_MAX - 1; i++) {
    reason[i] = 'a';
  }
  reason[QXCONN_REASON_MAX - 1] = 0xc3;
  reason[QXCONN_REASON_MAX]     = 0xa9;
  qxcnt_open(30000, 30000);
  CHECK(qxconn_close(&qxcnt_c, 2, wired_span_of(reason, sizeof reason), &o));
  CHECK(qxct_close_of(&o, &f) && f.reason_len == QXCONN_REASON_MAX - 1);
  CHECK(utf8_valid(wired_span_of(f.reason, (usz)f.reason_len)));
}

void test_qxconn(void) {
  test_qxconn_stub_frame_then_ping_answered();
  test_qxconn_stub_frame_then_forbidden_fee();
  test_qxconn_stub_frame_truncated_fee();
  test_qxconn_stream_nolen_runs_to_end();
  test_qxconn_nothing_before_start();
  test_qxconn_tp_timeout_zero_none();
  test_qxconn_close_reason_truncated();
  test_qxconn_close_reason_utf8_boundary();
  test_qxconn_start_emits_tp_first();
  test_qxconn_first_frame_not_tp_closes();
  test_qxconn_second_tp_closes_pv();
  test_qxconn_tp_len_past_record_fee();
  test_qxconn_tp_bad_params_tpe();
  test_qxconn_tp_timeout_pv();
  test_qxconn_ping_echo();
  test_qxconn_ping_coalesce();
  test_qxconn_ping_answer_retried_on_tick();
  test_qxconn_ping_resp_unsolicited_pv();
  test_qxconn_ping_resp_above_sent_pv();
  test_qxconn_ping_req_nonincreasing_pv();
  test_qxconn_ping_seq_increasing();
  test_qxconn_idle_min_of_both();
  test_qxconn_idle_restart_on_record_and_write();
  test_qxconn_idle_none_never_fires();
  test_qxconn_close_app_code();
  test_qxconn_peer_close_answered_once();
  test_qxconn_peer_close_truncated_fee();
  test_qxconn_abort_no_output();
  test_qxconn_monitor_small_records_closes();
  test_qxconn_forbidden_frame_fee();
  test_qxconn_ws_padding_before_tp_ok();
  test_qxconn_pump_two_ends();
}
