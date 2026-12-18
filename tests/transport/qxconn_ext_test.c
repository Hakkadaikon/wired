#include "app/datagram/datagram/datagram.h"
#include "common/diag/error/error.h"
#include "qxconn_fixture.h"
#include "test.h"
#include "transport/packet/frame/frame/stream_ctl.h"

/* QMux DATAGRAM (RFC 9221 3-5; draft-ietf-quic-qmux-02 9.1) and
 * RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11 3-5;
 * draft-ietf-quic-qmux-02 9.2). */

/* What one endpoint's callbacks saw. */
typedef struct {
  u64 bytes;    /* stream bytes delivered */
  u64 reset_at; /* bytes delivered when on_reset fired */
  u64 code;
  int resets;
  int fins; /* on_stream calls with fin set */
  int closes;
  int dgrams;
  usz dgram_n; /* length of the last datagram */
  int bad;     /* datagram bytes off the qxcxt_pat pattern */
} qxcxt_log;

static u8 qxcxt_pat[QXREC_MAX];

static void qxcxt_on_stream(void* ctx, u64 sid, wired_span d, int fin) {
  (void)sid;
  ((qxcxt_log*)ctx)->bytes += d.n;
  ((qxcxt_log*)ctx)->fins += fin;
}

static void qxcxt_on_reset(void* ctx, u64 sid, u64 code) {
  qxcxt_log* l = ctx;
  (void)sid;
  l->code     = code;
  l->reset_at = l->bytes;
  l->resets++;
}

static void qxcxt_on_stop(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}

static void qxcxt_on_dgram(void* ctx, wired_span d) {
  qxcxt_log* l = ctx;
  for (usz i = 0; i < d.n; i++) {
    l->bad += d.p[i] != qxcxt_pat[i];
  }
  l->dgram_n = d.n;
  l->dgrams++;
}

static void qxcxt_on_ready(void* ctx) { (void)ctx; }

static void qxcxt_on_close(void* ctx, int cause, u64 code, wired_span r) {
  (void)cause, (void)code, (void)r;
  ((qxcxt_log*)ctx)->closes++;
}

static const qxconn_ev qxcxt_ev = {
    qxcxt_on_stream, qxcxt_on_reset, qxcxt_on_stop,
    qxcxt_on_dgram,  qxcxt_on_ready, qxcxt_on_close,
};

static qxconn     qxcxt_s; /* server under test */
static qxconn     qxcxt_c; /* client peer */
static qxcxt_log  qxcxt_ls;
static qxcxt_log  qxcxt_lc;
static u8         qxcxt_f[QXREC_BUF];
static u8         qxcxt_ob[QXREC_BUF * 2];
static u8         qxcxt_cb[QXREC_BUF * 2];
static wired_obuf qxcxt_o; /* server output */

/* MoQT parameters with DATAGRAM (max_datagram_frame_size dg) and
 * reset_stream_at (rsa). */
static qxtp qxcxt_tp(u64 dg, int rsa) {
  qxtp tp                    = qxct_tp(30000);
  tp.max_datagram_frame_size = dg;
  tp.reset_stream_at         = rsa;
  return tp;
}

/* Feed one record of frames to the server; its output replaces qxcxt_o. */
static int qxcxt_in(const u8* p, usz n) {
  qxcxt_o = obuf_of(qxcxt_ob, sizeof qxcxt_ob);
  return qxconn_on_record(&qxcxt_s, wired_span_of(p, n), &qxcxt_o, 1);
}

/* Server with local parameters, open on the peer's. */
static void qxcxt_srv(const qxtp* local, const qxtp* peer) {
  wired_obuf f = obuf_of(qxcxt_f, sizeof qxcxt_f);
  qxcxt_ls     = (qxcxt_log){0};
  qxconn_init(&qxcxt_s, 1, local, &qxcxt_ev, &qxcxt_ls, 0, 10000);
  qxcxt_o = obuf_of(qxcxt_ob, sizeof qxcxt_ob);
  qxconn_start(&qxcxt_s, &qxcxt_o);
  qxtp_put_frame(&f, peer);
  qxcxt_in(f.p, f.len);
}

/* Server with DATAGRAM up to dg and reset_stream_at as rsa. */
static void qxcxt_srv_ext(u64 dg, int rsa) {
  qxtp local = qxcxt_tp(dg, rsa);
  qxtp peer  = qxcxt_tp(QXREC_MAX, 1);
  qxcxt_srv(&local, &peer);
}

/* Client and server, open on each other's parameters: tc is the client's,
 * ts the server's. */
static void qxcxt_pair(const qxtp* tc, const qxtp* ts) {
  wired_obuf a = obuf_of(qxcxt_ob, sizeof qxcxt_ob);
  wired_obuf b = obuf_of(qxcxt_cb, sizeof qxcxt_cb);
  wired_obuf r = obuf_of(qxcxt_f, sizeof qxcxt_f);
  qxcxt_ls     = (qxcxt_log){0};
  qxcxt_lc     = (qxcxt_log){0};
  qxconn_init(&qxcxt_s, 1, ts, &qxcxt_ev, &qxcxt_ls, 0, 10000);
  qxconn_init(&qxcxt_c, 0, tc, &qxcxt_ev, &qxcxt_lc, 0, 10000);
  qxconn_start(&qxcxt_s, &a);
  qxconn_start(&qxcxt_c, &b);
  qxct_pump(&a, &qxcxt_c, &r, 1);
  qxct_pump(&b, &qxcxt_s, &r, 1);
}

static void qxcxt_pair_ext(u64 dg, int rsa) {
  qxtp tp = qxcxt_tp(dg, rsa);
  qxcxt_pair(&tp, &tp);
}

/* The server's output is one transport CONNECTION_CLOSE with code. */
static int qxcxt_closed(u64 code) {
  conn_close_frame f = {0};
  return qxct_close_of(&qxcxt_o, &f) && !f.is_app && f.error_code == code &&
         qxcxt_ls.closes == 1;
}

/* A DATAGRAM 0x30 of qxcxt_pat[0..n) in to the server. */
static int qxcxt_dgram(usz n) {
  datagram_frame f = {n, qxcxt_pat};
  return qxcxt_in(
      qxcxt_f, datagram_encode(wired_mspan_of(qxcxt_f, sizeof qxcxt_f), &f, 0));
}

/* A STREAM frame of n bytes at off on stream 0 in to the server. */
static int qxcxt_stream(u64 off, usz n) {
  stream_frame f = {0, off, n, qxcxt_pat, 0};
  return qxcxt_in(qxcxt_f, frame_put_stream(qxcxt_f, sizeof qxcxt_f, &f));
}

/* A RESET_STREAM_AT on stream 0 in to the server. */
static int qxcxt_rsa(u64 code, u64 fin, u64 rel) {
  reset_stream_at_frame f = {0, code, fin, rel};
  return qxcxt_in(qxcxt_f, reset_stream_at_encode(qxcxt_f, 40, &f));
}

static void test_qxconn_dgram_roundtrip(void) {
  /* 0x31 with Length 3, then 0x30 running to the record end (RFC 9221 4). */
  static const u8 rec[7] = {0x31, 0x03, 0x00, 0x01, 0x02, 0x30, 0x00};
  wired_obuf      b      = obuf_of(qxcxt_cb, sizeof qxcxt_cb);
  wired_obuf      r      = obuf_of(qxcxt_f, sizeof qxcxt_f);
  for (usz i = 0; i < sizeof qxcxt_pat; i++) {
    qxcxt_pat[i] = (u8)i;
  }
  qxcxt_pair_ext(QXREC_MAX, 0);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 5), &b) == 1);
  CHECK(b.len == 2 + 1 + 5 && b.p[2] == FRAME_DATAGRAM);
  CHECK(qxct_pump(&b, &qxcxt_s, &r, 1) && qxcxt_ls.closes == 0);
  CHECK(qxcxt_ls.dgrams == 1 && qxcxt_ls.dgram_n == 5 && qxcxt_ls.bad == 0);
  CHECK(qxcxt_in(rec, sizeof rec) == 1);
  CHECK(qxcxt_ls.dgrams == 3 && qxcxt_ls.dgram_n == 1 && qxcxt_ls.bad == 0);
  b.len = 0;
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 0), &b) == 1);
  CHECK(qxct_pump(&b, &qxcxt_s, &r, 1) && qxcxt_ls.dgram_n == 0);
}

static void test_qxconn_dgram_unadvertised_pv(void) {
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_dgram(1) == 0);
  CHECK(qxcxt_closed(ERR_PROTOCOL_VIOLATION) && qxcxt_ls.dgrams == 0);
}

/* RFC 9221 3: the limit covers the whole frame, type byte included. */
static void test_qxconn_dgram_oversize_pv(void) {
  qxcxt_srv_ext(10, 0);
  CHECK(qxcxt_dgram(9) == 1 && qxcxt_ls.dgrams == 1);
  CHECK(qxcxt_dgram(10) == 0);
  CHECK(qxcxt_closed(ERR_PROTOCOL_VIOLATION) && qxcxt_ls.dgrams == 1);
}

/* draft-ietf-quic-qmux-02 9.1: a lone 0x30 frame in a 16382-byte record
 * carries 16381 bytes. */
static void test_qxconn_dgram_max_16381(void) {
  static u8  big[QXREC_BUF];
  wired_obuf b = obuf_of(big, sizeof big);
  wired_obuf r = obuf_of(qxcxt_f, sizeof qxcxt_f);
  usz        off;
  qxtp       tc = qxcxt_tp(QXREC_MAX, 0);
  qxtp       ts = qxcxt_tp(100, 0);
  qxcxt_pair_ext(65535, 0);
  CHECK(qxconn_dgram_max(&qxcxt_c) == 16381);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 16382), &b) == 0);
  CHECK(b.len == 0);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 16381), &b) == 1);
  off = 0;
  CHECK(qxct_rec(&b, &off).n == QXREC_MAX && off == b.len);
  CHECK(qxct_pump(&b, &qxcxt_s, &r, 1) && qxcxt_ls.closes == 0);
  CHECK(qxcxt_ls.dgram_n == 16381 && qxcxt_ls.bad == 0);
  qxcxt_pair(&tc, &ts);
  CHECK(qxconn_dgram_max(&qxcxt_c) == 99);
  b.len = 0;
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 100), &b) == 0);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 99), &b) == 1);
}

/* RFC 9221 3: no DATAGRAM before a non-zero max_datagram_frame_size. */
static void test_qxconn_dgram_refused_when_peer_zero(void) {
  wired_obuf b  = obuf_of(qxcxt_cb, sizeof qxcxt_cb);
  qxtp       tc = qxcxt_tp(QXREC_MAX, 0);
  qxtp       ts = qxcxt_tp(0, 0);
  qxconn_init(&qxcxt_c, 0, &tc, &qxcxt_ev, &qxcxt_lc, 0, 10000);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 1), &b) == 0);
  qxconn_start(&qxcxt_c, &b);
  b.len = 0;
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 1), &b) == 0);
  qxcxt_pair(&tc, &ts);
  CHECK(qxconn_dgram_max(&qxcxt_c) == 0);
  CHECK(qxconn_send_dgram(&qxcxt_c, wired_span_of(qxcxt_pat, 0), &b) == 0);
  CHECK(b.len == 0);
}

/* draft-ietf-quic-qmux-02 9.2: the reset is signalled once Reliable Size
 * bytes reached the application; data past it is dropped. */
static void test_qxconn_rsa_delivers_up_to_reliable(void) {
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_stream(0, 60) == 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1);
  CHECK(qxcxt_ls.bytes == 60 && qxcxt_ls.resets == 1);
  CHECK(qxcxt_ls.reset_at == 60 && qxcxt_ls.code == 7);
  /* Reliable data still to come after the frame (5.3, Size Known). */
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_stream(0, 30) == 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1 && qxcxt_ls.resets == 0);
  CHECK(qxcxt_stream(30, 30) == 1);
  CHECK(qxcxt_ls.resets == 1 && qxcxt_ls.reset_at == 60);
  CHECK(qxcxt_stream(60, 10) == 1);
  CHECK(qxcxt_ls.bytes == 60 && qxcxt_ls.closes == 0);
}

static void test_qxconn_rsa_reliable_gt_final_fee(void) {
  /* Stream 0, code 7, Final Size 10, Reliable Size 11 (the encoder refuses
   * to build it). */
  static const u8 rec[5] = {FRAME_RESET_STREAM_AT, 0x00, 0x07, 0x0a, 0x0b};
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_in(rec, sizeof rec) == 0);
  CHECK(qxcxt_closed(ERR_FRAME_ENCODING_ERROR) && qxcxt_ls.resets == 0);
}

/* 4: Final Size is under stream flow control. */
static void test_qxconn_rsa_over_credit_fce(void) {
  u64 win = qxct_tp(0).initial_max_stream_data_bidi_remote;
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_rsa(7, win, 0) == 1 && qxcxt_ls.resets == 1);
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_rsa(7, win + 1, 0) == 0);
  CHECK(qxcxt_closed(ERR_FLOW_CONTROL_ERROR) && qxcxt_ls.resets == 0);
}

/* 5.2: the error code may not change, in RESET_STREAM_AT or RESET_STREAM. */
static void test_qxconn_rsa_code_change_sse(void) {
  reset_stream_frame rs = {0, 8, 100};
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1);
  CHECK(qxcxt_rsa(8, 100, 50) == 0);
  CHECK(qxcxt_closed(ERR_STREAM_STATE_ERROR));
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1);
  CHECK(qxcxt_in(qxcxt_f, reset_stream_encode(qxcxt_f, 40, &rs)) == 0);
  CHECK(qxcxt_closed(ERR_STREAM_STATE_ERROR));
}

static void test_qxconn_rsa_final_change_fse(void) {
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_rsa(7, 100, 0) == 1 && qxcxt_ls.resets == 1);
  CHECK(qxcxt_rsa(7, 101, 0) == 0);
  CHECK(qxcxt_closed(ERR_FINAL_SIZE_ERROR));
}

/* 5.2: a raised Reliable Size is ignored, a lowered one applies. */
static void test_qxconn_rsa_increase_ignored(void) {
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_stream(0, 30) == 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1);
  CHECK(qxcxt_rsa(7, 100, 80) == 1 && qxcxt_ls.resets == 0);
  CHECK(qxcxt_stream(30, 30) == 1);
  CHECK(qxcxt_ls.resets == 1 && qxcxt_ls.reset_at == 60);
  CHECK(qxcxt_ls.closes == 0);
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_stream(0, 30) == 1);
  CHECK(qxcxt_rsa(7, 100, 60) == 1);
  CHECK(qxcxt_rsa(7, 100, 20) == 1);
  CHECK(qxcxt_ls.resets == 1 && qxcxt_ls.reset_at == 30);
}

/* A STREAM frame of n bytes at off on sid, with fin, in to the server. */
static int qxcxt_stream_on(u64 sid, u64 off, usz n, int fin) {
  stream_frame f = {sid, off, n, qxcxt_pat, (u8)fin};
  return qxcxt_in(qxcxt_f, frame_put_stream(qxcxt_f, sizeof qxcxt_f, &f));
}

/* RFC 9000 has no code-change error: without reset_stream_at
 * (reliable-stream-reset 5.2 not negotiated) a second RESET_STREAM with
 * another code is accepted. */
static void test_qxconn_rst_code_change_unnegotiated_ok(void) {
  reset_stream_frame rs = {0, 7, 100};
  qxcxt_srv_ext(QXREC_MAX, 0);
  CHECK(qxcxt_in(qxcxt_f, reset_stream_encode(qxcxt_f, 40, &rs)) == 1);
  rs.error_code = 8;
  CHECK(qxcxt_in(qxcxt_f, reset_stream_encode(qxcxt_f, 40, &rs)) == 1);
  CHECK(qxcxt_ls.closes == 0 && qxcxt_ls.resets == 1);
}

/* RFC 9000 4.5: a waiting RESET_STREAM_AT's Final Size holds connection
 * credit at once; the reliable bytes then arriving are not charged again.
 * A 1000-byte connection window and a Final Size of 499 stay below the
 * half-window MAX_DATA raise (qxconn_fc.c), so the window does not move. */
static void test_qxconn_rsa_reserves_conn_credit(void) {
  qxtp local             = qxcxt_tp(0, 1);
  qxtp peer              = qxcxt_tp(QXREC_MAX, 1);
  local.initial_max_data = 1000;
  qxcxt_srv(&local, &peer);
  CHECK(qxcxt_rsa(7, 499, 20) == 1 && qxcxt_ls.resets == 0);
  CHECK(qxcxt_stream_on(4, 0, 502, 0) == 0);
  CHECK(qxcxt_closed(ERR_FLOW_CONTROL_ERROR));
  qxcxt_srv(&local, &peer);
  CHECK(qxcxt_rsa(7, 499, 20) == 1);
  CHECK(qxcxt_stream_on(0, 0, 20, 0) == 1);
  CHECK(qxcxt_ls.closes == 0 && qxcxt_ls.resets == 1);
  CHECK(qxcxt_s.rx_data == 499);
}

/* A repeated RESET_STREAM_AT (same Final Size, same Reliable Size) on a
 * waiting stream takes no more connection credit (RFC 9000 4.5). Both
 * frames ride one record, so no MAX_DATA raise comes between them: a
 * second charge of 501 would pass the 1000-byte window. */
static void test_qxconn_rsa_repeat_no_recharge(void) {
  qxtp                  local = qxcxt_tp(0, 1);
  qxtp                  peer  = qxcxt_tp(QXREC_MAX, 1);
  reset_stream_at_frame f     = {0, 7, 501, 20};
  usz                   n;
  local.initial_max_data = 1000;
  qxcxt_srv(&local, &peer);
  n = reset_stream_at_encode(qxcxt_f, 40, &f);
  n += reset_stream_at_encode(qxcxt_f + n, 40, &f);
  CHECK(qxcxt_in(qxcxt_f, n) == 1);
  CHECK(qxcxt_ls.closes == 0 && qxcxt_s.rx_data == 501);
}

/* 9.2: the reset alone ends a waiting stream; the FIN that completes it is
 * not reported as well. */
static void test_qxconn_rsa_fin_reports_reset_only(void) {
  qxcxt_srv_ext(0, 1);
  CHECK(qxcxt_stream(0, 30) == 1);
  CHECK(qxcxt_rsa(7, 60, 60) == 1);
  CHECK(qxcxt_stream_on(0, 30, 30, 1) == 1);
  CHECK(qxcxt_ls.fins == 0 && qxcxt_ls.resets == 1);
  CHECK(qxcxt_ls.reset_at == 60);
}

/* qxfr: a frame type we did not advertise is unknown (RFC 9000 12.4). */
static void test_qxconn_rsa_unnegotiated_fee(void) {
  qxcxt_srv_ext(QXREC_MAX, 0);
  CHECK(qxcxt_rsa(7, 100, 60) == 0);
  CHECK(qxcxt_closed(ERR_FRAME_ENCODING_ERROR));
}

/* The frame in out's only record, decoded as RESET_STREAM_AT. */
static int qxcxt_rsa_of(const wired_obuf* o, reset_stream_at_frame* f) {
  usz        off = 0;
  wired_span fr  = qxct_rec(o, &off);
  return fr.n && off == o->len && fr.p[0] == FRAME_RESET_STREAM_AT &&
         reset_stream_at_decode(fr.p, fr.n, f) == fr.n;
}

/* 5.2: never a larger Reliable Size later, and never past what was sent
 * (4: at most Final Size). */
static void test_qxconn_rsa_sender_never_increases(void) {
  wired_obuf            b = obuf_of(qxcxt_cb, sizeof qxcxt_cb);
  wired_obuf            r = obuf_of(qxcxt_f, sizeof qxcxt_f);
  reset_stream_at_frame f = {0};
  qxcxt_pair_ext(0, 1);
  CHECK(qxconn_open(&qxcxt_c, 1) == 0);
  CHECK(qxconn_send(&qxcxt_c, 0, wired_span_of(qxcxt_pat, 100), 0, &b) == 1);
  CHECK(qxct_pump(&b, &qxcxt_s, &r, 1) && qxcxt_ls.bytes == 100);
  b.len = 0;
  CHECK(qxconn_reset(&qxcxt_c, 0, 9, 60, &b) == 1);
  CHECK(qxcxt_rsa_of(&b, &f) && f.final_size == 100 && f.reliable_size == 60);
  CHECK(qxconn_reset(&qxcxt_c, 0, 9, 80, &b) == 0);
  CHECK(qxct_pump(&b, &qxcxt_s, &r, 1) && qxcxt_ls.resets == 1);
  CHECK(qxcxt_ls.code == 9 && qxcxt_ls.closes == 0);
  b.len = 0;
  CHECK(qxconn_open(&qxcxt_c, 1) == 4);
  CHECK(qxconn_send(&qxcxt_c, 4, wired_span_of(qxcxt_pat, 10), 0, &b) == 1);
  b.len = 0;
  CHECK(qxconn_reset(&qxcxt_c, 4, 9, 500, &b) == 1);
  CHECK(qxcxt_rsa_of(&b, &f) && f.final_size == 10 && f.reliable_size == 10);
}

/* 3: no RESET_STREAM_AT unless the peer advertised reset_stream_at. */
static void test_qxconn_rsa_unadvertised_sends_reset_stream(void) {
  wired_obuf b = obuf_of(qxcxt_cb, sizeof qxcxt_cb);
  usz        off;
  qxtp       tc = qxcxt_tp(0, 1);
  qxtp       ts = qxcxt_tp(0, 0);
  qxcxt_pair(&tc, &ts);
  CHECK(qxconn_open(&qxcxt_c, 1) == 0);
  CHECK(qxconn_send(&qxcxt_c, 0, wired_span_of(qxcxt_pat, 10), 0, &b) == 1);
  b.len = 0;
  CHECK(qxconn_reset(&qxcxt_c, 0, 9, 5, &b) == 1);
  off = 0;
  CHECK(qxct_rec(&b, &off).p[0] == FRAME_RESET_STREAM && off == b.len);
}

void test_qxconn_ext(void) {
  test_qxconn_dgram_roundtrip();
  test_qxconn_dgram_unadvertised_pv();
  test_qxconn_dgram_oversize_pv();
  test_qxconn_dgram_max_16381();
  test_qxconn_dgram_refused_when_peer_zero();
  test_qxconn_rsa_delivers_up_to_reliable();
  test_qxconn_rsa_reliable_gt_final_fee();
  test_qxconn_rsa_over_credit_fce();
  test_qxconn_rsa_code_change_sse();
  test_qxconn_rsa_final_change_fse();
  test_qxconn_rsa_increase_ignored();
  test_qxconn_rst_code_change_unnegotiated_ok();
  test_qxconn_rsa_reserves_conn_credit();
  test_qxconn_rsa_repeat_no_recharge();
  test_qxconn_rsa_fin_reports_reset_only();
  test_qxconn_rsa_unnegotiated_fee();
  test_qxconn_rsa_sender_never_increases();
  test_qxconn_rsa_unadvertised_sends_reset_stream();
}
