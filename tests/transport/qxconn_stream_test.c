#include "common/diag/error/error.h"
#include "qxconn_fixture.h"
#include "test.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/packet/frame/pipeline/framewalk.h"

/* QMux streams and flow control: draft-ietf-quic-qmux-02 4, 4.1, 6, 12.2;
 * RFC 9000 2.1, 3.5, 4, 19.4-19.14. */

/* What one endpoint's stream callbacks saw. */
typedef struct {
  qxconn* c;
  u64     sid;
  u64     bytes;
  u64     code;
  int     calls;
  int     fins;
  int     resets;
  int     stops;
  int     closes;
  int     bad;  /* bytes off the qxcst_pat pattern */
  int     hold; /* hold every stream on delivery */
} qxcst_log;

static u8 qxcst_pat[65536];

static void qxcst_on_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxcst_log* l = ctx;
  for (usz i = 0; i < d.n; i++) {
    l->bad += d.p[i] != qxcst_pat[l->bytes + i];
  }
  l->sid = sid;
  l->bytes += d.n;
  l->fins += fin;
  l->calls++;
  if (l->hold) {
    qxconn_hold(l->c, sid, 1);
  }
}

static void qxcst_on_reset(void* ctx, u64 sid, u64 code) {
  qxcst_log* l = ctx;
  l->sid       = sid;
  l->code      = code;
  l->resets++;
}

static void qxcst_on_stop(void* ctx, u64 sid, u64 code) {
  qxcst_log* l = ctx;
  l->sid       = sid;
  l->code      = code;
  l->stops++;
}

static void qxcst_on_dgram(void* ctx, wired_span d) { (void)ctx, (void)d; }

static void qxcst_on_ready(void* ctx) { (void)ctx; }

static void qxcst_on_close(void* ctx, int cause, u64 code, wired_span r) {
  (void)cause, (void)r;
  ((qxcst_log*)ctx)->closes++;
  ((qxcst_log*)ctx)->code = code;
}

static const qxconn_ev qxcst_ev = {
    qxcst_on_stream, qxcst_on_reset, qxcst_on_stop,
    qxcst_on_dgram,  qxcst_on_ready, qxcst_on_close,
};

static qxconn     qxcst_s; /* server under test */
static qxconn     qxcst_c; /* client peer */
static qxcst_log  qxcst_ls;
static qxcst_log  qxcst_lc;
static u8         qxcst_f[QXREC_BUF];
static u8         qxcst_ob[QXREC_BUF * 5];
static u8         qxcst_cb[QXREC_BUF * 5];
static wired_obuf qxcst_o; /* server output */

/* Feed one record of frames to the server; its output replaces qxcst_o. */
static int qxcst_in(const u8* p, usz n) {
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  return qxconn_on_record(&qxcst_s, wired_span_of(p, n), &qxcst_o, 1);
}

static void qxcst_log_init(qxcst_log* l, qxconn* c) {
  *l   = (qxcst_log){0};
  l->c = c;
}

/* Server with local parameters, open on the peer's. */
static void qxcst_srv(const qxtp* local, const qxtp* peer) {
  wired_obuf f = obuf_of(qxcst_f, sizeof qxcst_f);
  qxcst_log_init(&qxcst_ls, &qxcst_s);
  qxconn_init(&qxcst_s, 1, local, &qxcst_ev, &qxcst_ls, 0, 10000);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  qxconn_start(&qxcst_s, &qxcst_o);
  qxtp_put_frame(&f, peer);
  qxcst_in(f.p, f.len);
}

static void qxcst_srv0(void) {
  qxtp tp = qxct_tp(30000);
  qxcst_srv(&tp, &tp);
}

/* A STREAM frame (OFF and LEN) of qxcst_pat[0..n) in to the server. */
static int qxcst_stream(u64 sid, u64 off, usz n, int fin) {
  stream_frame f = {sid, off, n, qxcst_pat, (u8)fin};
  return qxcst_in(qxcst_f, frame_put_stream(qxcst_f, sizeof qxcst_f, &f));
}

/* The server's output is one transport CONNECTION_CLOSE with code. */
static int qxcst_closed(u64 code) {
  conn_close_frame f = {0};
  return qxct_close_of(&qxcst_o, &f) && !f.is_app && f.error_code == code &&
         qxcst_ls.closes == 1;
}

/* The Frames of qxcst_o when it is exactly one record, else empty. */
static wired_span qxcst_one(void) {
  usz        off = 0;
  wired_span fr  = qxct_rec(&qxcst_o, &off);
  return off == qxcst_o.len ? fr : wired_span_of(0, 0);
}

/* Client and server, both started and open on each other's parameters. */
static void qxcst_pair(void) {
  qxtp       tp = qxct_tp(30000);
  wired_obuf a  = obuf_of(qxcst_ob, sizeof qxcst_ob);
  wired_obuf b  = obuf_of(qxcst_cb, sizeof qxcst_cb);
  wired_obuf r  = obuf_of(qxcst_f, sizeof qxcst_f);
  qxcst_log_init(&qxcst_ls, &qxcst_s);
  qxcst_log_init(&qxcst_lc, &qxcst_c);
  qxconn_init(&qxcst_s, 1, &tp, &qxcst_ev, &qxcst_ls, 0, 10000);
  qxconn_init(&qxcst_c, 0, &tp, &qxcst_ev, &qxcst_lc, 0, 10000);
  qxconn_start(&qxcst_s, &a);
  qxconn_start(&qxcst_c, &b);
  qxct_pump(&a, &qxcst_c, &r, 1);
  qxct_pump(&b, &qxcst_s, &r, 1);
}

static void test_qxconn_stream_roundtrip_bidi_uni(void) {
  wired_obuf b = obuf_of(qxcst_cb, sizeof qxcst_cb);
  wired_obuf a = obuf_of(qxcst_ob, sizeof qxcst_ob);
  wired_obuf r = obuf_of(qxcst_f, sizeof qxcst_f);
  i64        bi;
  i64        uni;
  qxcst_pair();
  bi = qxconn_open(&qxcst_c, 1);
  CHECK(bi == 0);
  CHECK(qxconn_send(&qxcst_c, 0, wired_span_of(qxcst_pat, 5), 1, &b) == 1);
  CHECK(qxct_pump(&b, &qxcst_s, &r, 1) && qxcst_ls.closes == 0);
  CHECK(qxcst_ls.sid == 0 && qxcst_ls.bytes == 5 && qxcst_ls.fins == 1);
  uni = qxconn_open(&qxcst_s, 0);
  CHECK(uni == 3);
  CHECK(qxconn_send(&qxcst_s, 3, wired_span_of(qxcst_pat, 3), 1, &a) == 1);
  CHECK(qxconn_send(&qxcst_s, 0, wired_span_of(qxcst_pat, 2), 1, &a) == 1);
  CHECK(qxct_pump(&a, &qxcst_c, &r, 1) && qxcst_lc.closes == 0);
  CHECK(qxcst_lc.calls == 2 && qxcst_lc.bytes == 5 && qxcst_lc.fins == 2);
}

static int qxcst_recs_within(const wired_obuf* o, u64 max) {
  usz off = 0;
  int ok  = 1;
  while (off < o->len) {
    wired_span fr = qxct_rec(o, &off);
    ok &= fr.n != 0 && fr.n <= max;
  }
  return ok;
}

static void test_qxconn_stream_split_by_peer_record_max(void) {
  static u8  big[QXREC_BUF * 5];
  wired_obuf b = obuf_of(big, sizeof big);
  wired_obuf r = obuf_of(qxcst_f, sizeof qxcst_f);
  qxcst_pair();
  CHECK(qxconn_open(&qxcst_c, 1) == 0);
  CHECK(qxconn_send(&qxcst_c, 0, wired_span_of(qxcst_pat, 65536), 1, &b));
  CHECK(qxcst_recs_within(&b, QXREC_DEFAULT_SIZE));
  CHECK(qxct_pump(&b, &qxcst_s, &r, 1) && qxcst_ls.closes == 0);
  CHECK(qxcst_ls.bytes == 65536 && qxcst_ls.fins == 1 && qxcst_ls.bad == 0);
}

static void test_qxconn_offset_gap_pv(void) {
  qxcst_srv0();
  CHECK(qxcst_stream(0, 0, 2, 0) == 1);
  CHECK(qxcst_stream(0, 3, 1, 0) == 0 && qxcst_closed(ERR_PROTOCOL_VIOLATION));
  CHECK(qxcst_ls.calls == 1);
}

/* Offset 2^62-2 (8-byte varint) + length 2 passes 2^62-1 (RFC 9000 19.8). */
static void test_qxconn_offset_overflow_fee(void) {
  static const u8 f[13] = {0x0e, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
                           0xff, 0xff, 0xfe, 0x02, 'a',  'b'};
  qxcst_srv0();
  CHECK(qxcst_in(f, sizeof f) == 0 && qxcst_closed(ERR_FRAME_ENCODING_ERROR));
}

static void test_qxconn_stream_limit_error(void) {
  qxtp local                     = qxct_tp(30000);
  qxtp peer                      = qxct_tp(30000);
  local.initial_max_streams_bidi = 2;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(4, 0, 1, 0) == 1);
  CHECK(qxcst_stream(8, 0, 1, 0) == 0 && qxcst_closed(ERR_STREAM_LIMIT_ERROR));
}

static void test_qxconn_flow_control_error(void) {
  qxtp local                                = qxct_tp(30000);
  qxtp peer                                 = qxct_tp(30000);
  local.initial_max_stream_data_bidi_remote = 10;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(0, 0, 4, 0) == 1); /* 6 left: no raise yet */
  CHECK(qxcst_stream(0, 4, 7, 0) == 0 && qxcst_closed(ERR_FLOW_CONTROL_ERROR));
  local.initial_max_stream_data_bidi_remote = 100;
  local.initial_max_data                    = 10;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(0, 0, 4, 0) == 1);
  CHECK(qxcst_stream(4, 0, 7, 0) == 0 && qxcst_closed(ERR_FLOW_CONTROL_ERROR));
}

static void test_qxconn_final_size_error(void) {
  static u8          b[32];
  reset_stream_frame rs = {0, 1, 1};
  qxcst_srv0();
  CHECK(qxcst_stream(0, 0, 2, 1) == 1);
  CHECK(qxcst_stream(0, 2, 1, 0) == 0 && qxcst_closed(ERR_FINAL_SIZE_ERROR));
  qxcst_srv0();
  CHECK(qxcst_stream(4, 0, 2, 0) == 1);
  rs.stream_id = 4;
  CHECK(qxcst_in(b, reset_stream_encode(b, sizeof b, &rs)) == 0);
  CHECK(qxcst_closed(ERR_FINAL_SIZE_ERROR));
}

static void test_qxconn_wrong_direction_stream_state(void) {
  qxcst_srv0();
  CHECK(qxcst_stream(3, 0, 1, 0) == 0 && qxcst_closed(ERR_STREAM_STATE_ERROR));
  qxcst_srv0(); /* our bidi 1 was never opened */
  CHECK(qxcst_stream(1, 0, 1, 0) == 0 && qxcst_closed(ERR_STREAM_STATE_ERROR));
}

static void test_qxconn_open_implicit_lower(void) {
  qxtp local                     = qxct_tp(30000);
  qxtp peer                      = qxct_tp(30000);
  local.initial_max_streams_bidi = 3;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(8, 0, 1, 0) == 1);
  CHECK(qxcst_stream(0, 0, 1, 0) == 1 && qxcst_stream(4, 0, 1, 0) == 1);
  CHECK(qxcst_ls.calls == 3 && qxcst_ls.closes == 0);
}

static void test_qxconn_no_open_before_peer_tp(void) {
  static u8     b[16];
  qxtp          local = qxct_tp(30000);
  qxtp          peer  = qxct_tp(30000);
  wired_obuf    o     = obuf_of(qxcst_ob, sizeof qxcst_ob);
  streams_frame ms    = {1, 1};
  qxconn_init(&qxcst_s, 1, &local, &qxcst_ev, &qxcst_ls, 0, 10000);
  qxconn_start(&qxcst_s, &o);
  CHECK(qxconn_open(&qxcst_s, 1) == -1);
  peer.initial_max_streams_uni = 0;
  qxcst_srv(&local, &peer);
  CHECK(qxconn_open(&qxcst_s, 0) == -1);
  CHECK(qxcst_in(b, max_streams_encode(b, sizeof b, &ms)) == 1);
  CHECK(qxconn_open(&qxcst_s, 0) == 3 && qxconn_open(&qxcst_s, 0) == -1);
}

/* qxcst_o is one record with exactly one STREAM_DATA_BLOCKED(sid, v). */
static int qxcst_sdb_out(u64 sid, u64 v) {
  wired_span        fr = qxcst_one();
  stream_data_frame f  = {0};
  return fr.n && stream_data_blocked_decode(fr.p, fr.n, &f) == fr.n &&
         f.stream_id == sid && f.value == v;
}

static int qxcst_send(u64 sid, usz n) {
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  return qxconn_send(&qxcst_s, sid, wired_span_of(qxcst_pat, n), 0, &qxcst_o);
}

static void test_qxconn_send_refused_then_blocked_once(void) {
  static u8         b[16];
  qxtp              local                  = qxct_tp(30000);
  qxtp              peer                   = qxct_tp(30000);
  stream_data_frame md                     = {1, 21};
  peer.initial_max_stream_data_bidi_remote = 10;
  qxcst_srv(&local, &peer);
  CHECK(qxconn_open(&qxcst_s, 1) == 1);
  CHECK(qxcst_send(1, 11) == 0 && qxcst_sdb_out(1, 10));
  CHECK(qxcst_send(1, 11) == 0 && qxcst_o.len == 0);
  CHECK(qxcst_send(1, 10) == 1 && qxcst_o.len > 10);
  CHECK(qxcst_in(b, max_stream_data_encode(b, sizeof b, &md)) == 1);
  CHECK(qxcst_send(1, 11) == 1 && qxcst_send(1, 1) == 0);
  CHECK(qxcst_sdb_out(1, 21));
}

/* qxcst_o is one record with exactly one MAX_STREAM_DATA(sid, v). */
static int qxcst_msd_out(u64 sid, u64 v) {
  wired_span        fr = qxcst_one();
  stream_data_frame f  = {0};
  return fr.n && max_stream_data_decode(fr.p, fr.n, &f) == fr.n &&
         f.stream_id == sid && f.value == v;
}

static void qxcst_srv_window(u64 w) {
  qxtp local                                = qxct_tp(30000);
  qxtp peer                                 = qxct_tp(30000);
  local.initial_max_stream_data_bidi_remote = w;
  qxcst_srv(&local, &peer);
}

static void test_qxconn_max_stream_data_after_delivery(void) {
  qxcst_srv_window(100);
  CHECK(qxcst_stream(0, 0, 49, 0) == 1 && qxcst_o.len == 0);
  CHECK(qxcst_stream(0, 49, 1, 0) == 1 && qxcst_msd_out(0, 150));
  CHECK(qxcst_stream(0, 50, 50, 0) == 1 && qxcst_msd_out(0, 200));
}

static void test_qxconn_hold_stops_credit(void) {
  qxcst_srv_window(100);
  qxcst_ls.hold = 1;
  CHECK(qxcst_stream(0, 0, 60, 0) == 1 && qxcst_o.len == 0);
  CHECK(qxconn_hold(&qxcst_s, 0, 0) == 1 && qxconn_hold(&qxcst_s, 9, 0) == 0);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_tick(&qxcst_s, &qxcst_o, 2) == 1 && qxcst_msd_out(0, 160));
}

static void test_qxconn_stop_sending_answers_reset(void) {
  static u8          b[16];
  stop_sending_frame ss = {1, 9};
  reset_stream_frame rs = {0};
  wired_span         fr;
  qxcst_srv0();
  CHECK(qxconn_open(&qxcst_s, 1) == 1 && qxcst_send(1, 3) == 1);
  CHECK(qxcst_in(b, stop_sending_encode(b, sizeof b, &ss)) == 1);
  fr = qxcst_one();
  CHECK(fr.n && reset_stream_decode(fr.p, fr.n, &rs) == fr.n);
  CHECK(rs.stream_id == 1 && rs.error_code == 9 && rs.final_size == 3);
  CHECK(qxcst_ls.stops == 1 && qxcst_ls.code == 9);
  CHECK(qxcst_send(1, 1) == 0 && qxcst_o.len == 0);
}

/* Resets per stream index (bidi id >> 2) in every record of o. */
static int qxcst_resets[16];
static u64 qxcst_rcodes[16]; /* error code of the last reset per index */

static void qxcst_count_resets(const wired_obuf* o) {
  usz off = 0;
  while (off < o->len) {
    wired_span         fr = qxct_rec(o, &off);
    reset_stream_frame rs = {0};
    if (fr.n && reset_stream_decode(fr.p, fr.n, &rs) == fr.n) {
      qxcst_resets[(rs.stream_id >> 2) & 15]++;
      qxcst_rcodes[(rs.stream_id >> 2) & 15] = rs.error_code;
    }
  }
}

/* Streams 0..n-1 each got exactly one RESET_STREAM carrying code. */
static int qxcst_each_reset_once(int n, u64 code) {
  int ok = 1;
  for (int i = 0; i < n; i++) {
    ok &= qxcst_resets[i] == 1 && qxcst_rcodes[i] == code;
  }
  return ok;
}

/* RFC 9000 3.5: STOP_SENDING on 10 streams in one record whose answers do
 * not fit in out: the rest go out on tick, one RESET_STREAM per stream. */
static void test_qxconn_stop_reset_retried_on_tick(void) {
  static u8  b[256];
  static u8  small[20];
  wired_obuf in = obuf_of(b, sizeof b);
  wired_obuf o  = obuf_of(small, sizeof small);
  qxcst_srv0();
  bytes_memset(qxcst_resets, 0, sizeof qxcst_resets);
  bytes_memset(qxcst_rcodes, 0, sizeof qxcst_rcodes);
  for (u64 i = 0; i < 10; i++) {
    stop_sending_frame ss = {i << 2 | 1, 9};
    CHECK(qxconn_open(&qxcst_s, 1) == (i64)(i << 2 | 1));
    in.len += stop_sending_encode(in.p + in.len, in.cap - in.len, &ss);
  }
  CHECK(qxconn_on_record(&qxcst_s, wired_span_of(in.p, in.len), &o, 1) == 1);
  CHECK(o.len > 0);
  qxcst_count_resets(&o);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_tick(&qxcst_s, &qxcst_o, 2) == 1);
  qxcst_count_resets(&qxcst_o);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_tick(&qxcst_s, &qxcst_o, 3) == 1);
  qxcst_count_resets(&qxcst_o);
  CHECK(qxcst_each_reset_once(10, 9) && qxcst_ls.stops == 10);
}

/* A STOP_SENDING while out is full is answered once room appears. */
static void test_qxconn_stop_reset_after_full_out(void) {
  static u8          b[16];
  stop_sending_frame ss = {1, 7};
  wired_obuf         o  = obuf_of(b + 8, 0);
  usz                n  = stop_sending_encode(b, 8, &ss);
  qxcst_srv0();
  bytes_memset(qxcst_resets, 0, sizeof qxcst_resets);
  bytes_memset(qxcst_rcodes, 0, sizeof qxcst_rcodes);
  CHECK(qxconn_open(&qxcst_s, 1) == 1);
  CHECK(qxconn_on_record(&qxcst_s, wired_span_of(b, n), &o, 1) == 1);
  CHECK(o.len == 0);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_tick(&qxcst_s, &qxcst_o, 2) == 1);
  qxcst_count_resets(&qxcst_o);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_tick(&qxcst_s, &qxcst_o, 3) == 1 && qxcst_o.len == 0);
  CHECK(qxcst_each_reset_once(1, 7) && qxcst_ls.code == 7);
}

/* While its RESET_STREAM is owed, the stream takes no data and no FIN
 * (RFC 9000 3.5: the answer ends the send part). */
static void test_qxconn_send_refused_while_reset_owed(void) {
  static u8          b[16];
  stop_sending_frame ss = {1, 7};
  wired_obuf         o  = obuf_of(b + 8, 0);
  usz                n  = stop_sending_encode(b, 8, &ss);
  qxcst_srv0();
  CHECK(qxconn_open(&qxcst_s, 1) == 1);
  CHECK(qxconn_on_record(&qxcst_s, wired_span_of(b, n), &o, 1) == 1);
  CHECK(qxconn_writable(&qxcst_s, 1) == 0 && qxconn_credit(&qxcst_s, 1) == 0);
  CHECK(qxcst_send(1, 3) == 0 && qxcst_o.len == 0);
  qxcst_o = obuf_of(qxcst_ob, sizeof qxcst_ob);
  CHECK(qxconn_send(&qxcst_s, 1, wired_span_of(0, 0), 1, &qxcst_o) == 0);
  CHECK(qxcst_o.len == 0);
}

static void test_qxconn_never_reading_app_no_growth(void) {
  wired_obuf b = obuf_of(qxcst_cb, sizeof qxcst_cb);
  wired_obuf r = obuf_of(qxcst_f, sizeof qxcst_f);
  int        n = 0;
  qxcst_pair();
  qxcst_ls.hold = 1;
  CHECK(qxconn_open(&qxcst_c, 1) == 0);
  while (n < 100 &&
         qxconn_send(&qxcst_c, 0, wired_span_of(qxcst_pat, 4096), 0, &b)) {
    qxcst_ls.bytes = 0; /* each send restarts the pattern */
    qxct_pump(&b, &qxcst_s, &r, 1);
    b.len = 0;
    n++;
  }
  CHECK(n * 4096 == 262144 && r.len == 0 && qxcst_ls.closes == 0);
  CHECK(qxcst_ls.calls == 64 && qxcst_ls.bad == 0);
}

static void test_qxconn_late_stream_after_reset_ignored(void) {
  static u8          b[32];
  reset_stream_frame rs = {0, 7, 100};
  qxcst_srv0();
  CHECK(qxcst_in(b, reset_stream_encode(b, sizeof b, &rs)) == 1);
  CHECK(qxcst_ls.resets == 1 && qxcst_ls.code == 7);
  CHECK(qxcst_stream(0, 50, 10, 0) == 1 && qxcst_ls.calls == 0);
  CHECK(qxcst_o.len == 0 && qxcst_ls.closes == 0);
  rs.stream_id = 2; /* a peer uni stream: freed once reset */
  CHECK(qxcst_in(b, reset_stream_encode(b, sizeof b, &rs)) == 1);
  CHECK(qxcst_stream(2, 50, 10, 0) == 1 && qxcst_ls.calls == 0);
  CHECK(qxcst_ls.closes == 0);
}

/* An empty frame once the final size is known is a duplicate (RFC 9000
 * 2.2): no second callback. */
static void test_qxconn_duplicate_fin_one_callback(void) {
  qxcst_srv0();
  CHECK(qxcst_stream(0, 0, 2, 1) == 1);
  CHECK(qxcst_stream(0, 2, 0, 1) == 1 && qxcst_stream(0, 2, 0, 0) == 1);
  CHECK(qxcst_ls.calls == 1 && qxcst_ls.fins == 1 && qxcst_ls.closes == 0);
}

/* Data past the final size of a reset stream (RFC 9000 4.5). */
static void test_qxconn_data_past_reset_final_fse(void) {
  static u8          b[32];
  reset_stream_frame rs = {0, 7, 100};
  qxcst_srv0();
  CHECK(qxcst_in(b, reset_stream_encode(b, sizeof b, &rs)) == 1);
  CHECK(qxcst_stream(0, 95, 10, 0) == 0 && qxcst_closed(ERR_FINAL_SIZE_ERROR));
}

/* MoQT-like 100 + 100 both ways: our own streams leave the peer's 200
 * slots free, and a larger local count is clamped. */
static void test_qxconn_peer_slots_reserved(void) {
  qxtp local = qxct_tp(30000);
  qxtp peer  = qxct_tp(30000);
  int  n     = 0;
  qxcst_srv0();
  while (n < 100 && qxconn_open(&qxcst_s, 1) >= 0) {
    n++;
  }
  CHECK(n == QXCONN_MAX_STREAMS - 200);
  CHECK(qxcst_stream(4 * 99, 0, 1, 0) == 1);
  CHECK(qxcst_stream(4 * 99 + 2, 0, 1, 0) == 1 && qxcst_ls.closes == 0);
  local.initial_max_streams_bidi = 1000;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(4 * QXCONN_PEER_STREAMS_MAX, 0, 1, 0) == 0);
  CHECK(qxcst_closed(ERR_STREAM_LIMIT_ERROR));
}

static void test_qxconn_send_empty_nofin_noop(void) {
  qxcst_srv0();
  CHECK(qxconn_open(&qxcst_s, 1) == 1);
  CHECK(qxcst_send(1, 0) == 1 && qxcst_o.len == 0);
}

/* Not one frame of a type QMux forbids (draft-ietf-quic-qmux-02 4). */
static int qxcst_type_ok(u64 t) {
  return t != 0x01 && !(t >= 0x02 && t <= 0x03) && t != 0x06 && t != 0x07 &&
         !(t >= 0x18 && t <= 0x1b) && t != 0x1e;
}

/* Count o's frames; -1 when one is forbidden or unmeasurable. */
/* The frames of one record; -1 when one is forbidden or unmeasurable. */
static int qxcst_rec_frames(wired_span fr) {
  framewalk      it;
  framewalk_item f;
  int            n   = 0;
  int            bad = 0;
  framewalk_init(&it, fr.p, fr.n);
  while (framewalk_next(&it, &f)) {
    bad |= !qxcst_type_ok(f.type);
    n++;
  }
  return bad || it.remaining ? -1 : n;
}

static int qxcst_frames_ok(const wired_obuf* o) {
  usz off = 0;
  int n   = 0;
  int bad = 0;
  while (off < o->len) {
    int k = qxcst_rec_frames(qxct_rec(o, &off));
    bad |= k < 0;
    n += k;
  }
  return bad ? -1 : n;
}

static void test_qxconn_no_ack_frames_sent(void) {
  static u8          all[QXREC_BUF];
  static u8          b[16];
  wired_obuf         o                      = obuf_of(all, sizeof all);
  qxtp               local                  = qxct_tp(30000);
  qxtp               peer                   = qxct_tp(30000);
  stop_sending_frame ss                     = {3, 9};
  local.initial_max_stream_data_bidi_remote = 100;
  peer.initial_max_stream_data_bidi_remote  = 10;
  qxcst_srv(&local, &peer);
  CHECK(qxconn_open(&qxcst_s, 0) == 3 && qxconn_open(&qxcst_s, 1) == 1);
  CHECK(qxconn_send(&qxcst_s, 3, wired_span_of(qxcst_pat, 3), 0, &o));
  CHECK(qxconn_send(&qxcst_s, 1, wired_span_of(qxcst_pat, 11), 0, &o) == 0);
  CHECK(qxcst_stream(0, 0, 50, 0) == 1);
  bytes_memcpy(all + o.len, qxcst_ob, qxcst_o.len);
  o.len += qxcst_o.len;
  CHECK(qxcst_in(b, stop_sending_encode(b, sizeof b, &ss)) == 1);
  bytes_memcpy(all + o.len, qxcst_ob, qxcst_o.len);
  o.len += qxcst_o.len;
  CHECK(qxconn_stop(&qxcst_s, 0, 4, &o) && qxconn_reset(&qxcst_s, 1, 5, 0, &o));
  CHECK(qxcst_frames_ok(&o) == 6);
}

/* The BLOCKED frames are accepted and change nothing (RFC 9000 19.12-19.14);
 * STREAM_DATA_BLOCKED on our uni stream 3 has the wrong direction. */
static void test_qxconn_blocked_frames_accepted(void) {
  static u8         b[32];
  data_frame        d  = {5};
  stream_data_frame sd = {0, 5};
  streams_frame     sb = {7, 1};
  usz               n  = data_blocked_encode(b, sizeof b, &d);
  n += stream_data_blocked_encode(b + n, sizeof b - n, &sd);
  n += streams_blocked_encode(b + n, sizeof b - n, &sb);
  qxcst_srv0();
  CHECK(qxcst_in(b, n) == 1 && qxcst_o.len == 0 && qxcst_ls.closes == 0);
  sd.stream_id = 3;
  n            = stream_data_blocked_encode(b, sizeof b, &sd);
  CHECK(qxcst_in(b, n) == 0 && qxcst_closed(ERR_STREAM_STATE_ERROR));
}

/* Closed peer streams return their credit: MAX_STREAMS (RFC 9000 4.6). */
static void test_qxconn_max_streams_after_close(void) {
  qxtp          local = qxct_tp(30000);
  qxtp          peer  = qxct_tp(30000);
  wired_span    fr;
  streams_frame f               = {0};
  local.initial_max_streams_uni = 2;
  qxcst_srv(&local, &peer);
  CHECK(qxcst_stream(2, 0, 1, 1) == 1);
  fr = qxcst_one();
  CHECK(fr.n && max_streams_decode(fr.p, fr.n, &f) == fr.n);
  CHECK(f.uni == 1 && f.max_streams == 3);
  CHECK(qxcst_stream(10, 0, 1, 0) == 1 && qxcst_ls.closes == 0);
  CHECK(qxcst_stream(14, 0, 1, 0) == 0 && qxcst_closed(ERR_STREAM_LIMIT_ERROR));
}

/* MAX_STREAMS 2^60+1 (8-byte varint d0 00 .. 01), RFC 9000 19.11. */
static void test_qxconn_max_streams_over_2p60_fee(void) {
  static const u8 f[9] = {0x12, 0xd0, 0, 0, 0, 0, 0, 0, 0x01};
  qxcst_srv0();
  CHECK(qxcst_in(f, sizeof f) == 0 && qxcst_closed(ERR_FRAME_ENCODING_ERROR));
}

/* n MAX_DATA frames, each raising the peer's credit by 1 (12.2). */
static int qxcst_tiny_raises(int n) {
  static u8  b[QXREC_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  for (int i = 1; i <= n; i++) {
    data_frame d = {1048576 + (u64)i};
    o.len += max_data_encode(b + o.len, o.cap - o.len, &d);
  }
  return qxcst_in(b, o.len);
}

static void test_qxconn_tiny_credit_monitor_pv(void) {
  qxcst_srv0();
  CHECK(qxcst_tiny_raises(QXMON_TINY_CREDIT_PER_S) == 1);
  qxcst_srv0();
  CHECK(qxcst_tiny_raises(QXMON_TINY_CREDIT_PER_S + 1) == 0);
  CHECK(qxcst_closed(ERR_PROTOCOL_VIOLATION));
}

void test_qxconn_stream(void) {
  for (usz i = 0; i < sizeof qxcst_pat; i++) {
    qxcst_pat[i] = (u8)(i % 251);
  }
  test_qxconn_stream_roundtrip_bidi_uni();
  test_qxconn_stream_split_by_peer_record_max();
  test_qxconn_offset_gap_pv();
  test_qxconn_offset_overflow_fee();
  test_qxconn_stream_limit_error();
  test_qxconn_flow_control_error();
  test_qxconn_final_size_error();
  test_qxconn_wrong_direction_stream_state();
  test_qxconn_open_implicit_lower();
  test_qxconn_no_open_before_peer_tp();
  test_qxconn_send_refused_then_blocked_once();
  test_qxconn_max_stream_data_after_delivery();
  test_qxconn_hold_stops_credit();
  test_qxconn_stop_sending_answers_reset();
  test_qxconn_stop_reset_retried_on_tick();
  test_qxconn_stop_reset_after_full_out();
  test_qxconn_send_refused_while_reset_owed();
  test_qxconn_never_reading_app_no_growth();
  test_qxconn_late_stream_after_reset_ignored();
  test_qxconn_no_ack_frames_sent();
  test_qxconn_duplicate_fin_one_callback();
  test_qxconn_data_past_reset_final_fse();
  test_qxconn_peer_slots_reserved();
  test_qxconn_send_empty_nofin_noop();
  test_qxconn_blocked_frames_accepted();
  test_qxconn_max_streams_after_close();
  test_qxconn_max_streams_over_2p60_fee();
  test_qxconn_tiny_credit_monitor_pv();
}
