#include "app/http3/h3qx/h3qx.h"

#include "app/http3/request/h3req/reqbuild.h"
#include "app/http3/request/h3req/respparse.h"
#include "app/http3/request/h3reqenc/request_headers.h"
#include "app/qpack/qpack/error.h"
#include "app/qpack/qpack/string.h"
#include "app/qxsrv_fixture.h"

/* HTTP/3 over QMux (draft-kazuho-httpbis-http3-over-qmux-00, RFC 9114,
 * RFC 9204): an h3qx-02 connection against a tlsc + qxconn client over
 * loopback. QPACK bytes the client sends are hand-derived from RFC 9204
 * 4.3/4.5.1 and its Appendix A static table in the comments below. */

#define H3QXT_T0 1000

/* What the client saw: the server's three uni streams (sids 3, 7, 11)
 * and the response on the request stream (sid 0). */
static struct {
  u8  uni[3][96];
  usz uni_n[3];
  u8  resp[1024];
  usz resp_n;
  int resp_fin;
} h3qxt;

static void h3qxt_uni_take(u64 sid, wired_span d) {
  usz i = (usz)(sid / 4);
  usz k;
  if (i >= 3) {
    return;
  }
  k = (usz)u64_min(d.n, sizeof h3qxt.uni[0] - h3qxt.uni_n[i]);
  bytes_memcpy(h3qxt.uni[i] + h3qxt.uni_n[i], d.p, k);
  h3qxt.uni_n[i] += k;
}

static void h3qxt_resp_take(wired_span d, int fin) {
  usz k = (usz)u64_min(d.n, sizeof h3qxt.resp - h3qxt.resp_n);
  bytes_memcpy(h3qxt.resp + h3qxt.resp_n, d.p, k);
  h3qxt.resp_n += k;
  h3qxt.resp_fin |= fin;
}

static void h3qxt_hook(u64 sid, wired_span d, int fin) {
  if ((sid & 3) == 3) {
    h3qxt_uni_take(sid, d);
  }
  if ((sid & 3) == 0) {
    h3qxt_resp_take(d, fin);
  }
}

static int h3qxt_handler_hits;
static int h3qxt_dynhdr_seen;

static int h3qxt_hello(void* ctx, wired_http_exchange* x) {
  static const u8 hi[] = "hi";
  (void)ctx;
  h3qxt_handler_hits++;
  bytes_memcpy(x->body->p + x->body->len, hi, 2);
  x->body->len += 2;
  return 1;
}

/* Records whether the dynamic-table-encoded header arrived decoded. */
static int h3qxt_dyn_handler(void* ctx, wired_http_exchange* x) {
  wired_span v;
  (void)ctx;
  h3qxt_dynhdr_seen =
      wired_http_req_header(x->req, wired_span_of((const u8*)"x-a", 3), &v) &&
      v.n == 1 && v.p[0] == 'b';
  return 0;
}

static const u8 h3qxt_alpn[] = {7, 'h', '3', 'q', 'x', '-', '0', '2'};

/* A started TCP side with qmux_h3 and an open h3qx-02 client. */
static qxsrv* h3qxt_up(wired_http_handler http) {
  qxsrv* q;
  qxsrvt_h3 = 1;
  bytes_memset(&h3qxt, 0, sizeof h3qxt);
  h3qxt_handler_hits    = 0;
  h3qxt_dynhdr_seen     = 0;
  qxsrvt_cl_alpn        = wired_span_of(h3qxt_alpn, sizeof h3qxt_alpn);
  qxsrvt_cl_stream_hook = h3qxt_hook;
  q                     = qxsrvt_start(0);
  if (!q) {
    return 0;
  }
  qxsrvt_cfg.http = http;
  return qxsrvt_open(q, H3QXT_T0) ? q : 0;
}

static void h3qxt_end(void) {
  qxsrvt_cl_alpn        = wired_span_of(0, 0);
  qxsrvt_cl_stream_hook = 0;
  qxsrvt_h3             = 0;
  qxsrvt_end();
}

static int h3qxt_unis_ready(void) {
  return h3qxt.uni_n[0] >= 2 && h3qxt.uni_n[1] >= 1 && h3qxt.uni_n[2] >= 1;
}

static int h3qxt_resp_done(void) { return h3qxt.resp_fin; }

static int h3qxt_closed(void) { return qxsrvt_cl.closed_at != 0; }

/* A plain GET (static/literal QPACK only) on request stream 0. */
static int h3qxt_send_get(void) {
  static u8        fs[256];
  static u8        req[512];
  wired_obuf       fso = obuf_of(fs, sizeof fs);
  wired_obuf       ro  = obuf_of(req, sizeof req);
  h3req_headers_in in  = {
      wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"example.com", 11)};
  if (!h3req_enc_method(wired_span_of((const u8*)"GET", 3), &in, &fso) ||
      !h3req_build(wired_span_of(fso.p, fso.len), wired_span_of(0, 0), &ro)) {
    return 0;
  }
  return qxconn_open(&qxsrvt_cl.qx, 1) == 0 &&
         qxsrvt_cl_stream_send(0, wired_span_of(ro.p, ro.len), 1);
}

/* A request whose HEADERS field section fs references the dynamic table. */
static int h3qxt_send_fs(wired_span fs) {
  static u8  req[512];
  wired_obuf ro = obuf_of(req, sizeof req);
  if (!h3req_build(fs, wired_span_of(0, 0), &ro)) {
    return 0;
  }
  return qxconn_open(&qxsrvt_cl.qx, 1) == 0 &&
         qxsrvt_cl_stream_send(0, wired_span_of(ro.p, ro.len), 1);
}

/* RFC 9114 6.2.1: the server's control stream begins with type 0x00 and
 * a SETTINGS (0x04) frame; the QPACK streams carry 0x02 / 0x03. */
static void test_h3qx_settings_on_control_stream(void) {
  qxsrv* q = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_unis_ready));
  CHECK(h3qxt.uni[0][0] == 0x00 && h3qxt.uni[0][1] == 0x04);
  CHECK(h3qxt.uni[1][0] == 0x02);
  CHECK(h3qxt.uni[2][0] == 0x03);
  h3qxt_end();
}

/* A GET reaches wired_srvrun_handler.http; the response carries
 * :status 200 (static index 25 -> 0xd9) and the handler's body. */
static void test_h3qx_get_handler(void) {
  qxsrv*     q = h3qxt_up(h3qxt_hello);
  h3req_resp r;
  CHECK(q != 0);
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3req_resp_parse(wired_span_of(h3qxt.resp, h3qxt.resp_n), &r));
  CHECK(r.headers.n == 3 && r.headers.p[2] == 0xd9);
  CHECK(r.body.n == 2 && r.body.p[0] == 'h' && r.body.p[1] == 'i');
  CHECK(h3qxt_handler_hits == 1);
  h3qxt_end();
}

/* Without an http handler every request is answered 501: a literal
 * :status line (static name 24 -> 0x5f 0x09) whose value decodes "501". */
static void test_h3qx_get_501_without_http_handler(void) {
  qxsrv*     q = h3qxt_up(0);
  h3req_resp r;
  u8         v[8];
  wired_obuf vo = obuf_of(v, sizeof v);
  CHECK(q != 0);
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3req_resp_parse(wired_span_of(h3qxt.resp, h3qxt.resp_n), &r));
  CHECK(r.headers.n >= 5 && r.headers.p[2] == 0x5f && r.headers.p[3] == 0x09);
  CHECK(
      qpack_string_decode_pfx(
          wired_span_of(r.headers.p + 4, r.headers.n - 4), 7, &vo) > 0);
  CHECK(vo.len == 3 && v[0] == '5' && v[1] == '0' && v[2] == '1');
  CHECK(r.body.n == 0);
  h3qxt_end();
}

/* RFC 9204 4.3.1/4.3.3 encoder-stream bytes: stream type 0x02, Set
 * Dynamic Table Capacity 64, Insert With Literal Name x-a: b. */
static const u8 h3qxt_enc_ins[] = {0x02, 0x3f, 0x21, 0x43, 'x',
                                   '-',  'a',  0x01, 'b'};

/* RFC 9204 4.5.1: Required Insert Count 1 (encoded 2), Base 1; then
 * :method GET (0xd1), :scheme https (0xd7), :path / (0xc1), :authority
 * "a" (literal, static name 0), and the dynamic entry (relative 0). */
static const u8 h3qxt_dynfs[] = {0x02, 0x00, 0xd1, 0xd7, 0xc1,
                                 0x50, 0x01, 'a',  0x80};

/* Same, but Required Insert Count 2 (encoded 3): one more insert than
 * the encoder stream delivered. */
static const u8 h3qxt_badfs[] = {0x03, 0x00, 0xd1, 0xd7, 0xc1,
                                 0x50, 0x01, 'a',  0x80};

/* draft-kazuho-httpbis-http3-over-qmux-00 3.1: over QMux the insert
 * precedes the section that references it, so the request decodes at
 * once -- never blocked. */
static void test_h3qx_qpack_insert_then_reference_not_blocked(void) {
  qxsrv* q = h3qxt_up(h3qxt_dyn_handler);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(
      q && qxsrvt_cl_stream_send(
               2, wired_span_of(h3qxt_enc_ins, sizeof h3qxt_enc_ins), 0));
  CHECK(q && h3qxt_send_fs(wired_span_of(h3qxt_dynfs, sizeof h3qxt_dynfs)));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt.resp_n >= 3 && h3qxt.resp[h3qxt.resp_n - 1] == 0xd9);
  CHECK(h3qxt_dynhdr_seen == 1);
  h3qxt_end();
}

/* RFC 9204 2.2.3: a reference past the received inserts is a connection
 * error of type QPACK_DECOMPRESSION_FAILED (0x200). */
static void test_h3qx_reference_unreceived_entry_fails(void) {
  qxsrv* q = h3qxt_up(h3qxt_dyn_handler);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(
      q && qxsrvt_cl_stream_send(
               2, wired_span_of(h3qxt_enc_ins, sizeof h3qxt_enc_ins), 0));
  CHECK(q && h3qxt_send_fs(wired_span_of(h3qxt_badfs, sizeof h3qxt_badfs)));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsrvt_cl.code == QPACK_DECOMPRESSION_FAILED);
  CHECK(h3qxt_dynhdr_seen == 0);
  h3qxt_end();
}

/* RFC 9114 6.2.1: a control stream whose first frame is not SETTINGS
 * (here GOAWAY) closes the connection with H3_MISSING_SETTINGS (0x10a),
 * carried in an application CONNECTION_CLOSE (0x1d). */
static void test_h3qx_missing_settings_closes(void) {
  static const u8 badctrl[] = {0x00, 0x07, 0x01, 0x00};
  qxsrv*          q         = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(
      q && qxsrvt_cl_stream_send(2, wired_span_of(badctrl, sizeof badctrl), 0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsrvt_cl.code == H3_MISSING_SETTINGS);
  h3qxt_end();
}

/* The h3qx transport parameters leave room for the client's control and
 * QPACK streams: streams_uni >= 3, uni stream data >= 1024. */
static void test_qxsrv_h3qx_alpn_selected(void) {
  qxsrv* q = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(qxsrvt_cl.qx.peer.initial_max_streams_uni >= 3);
  CHECK(qxsrvt_cl.qx.peer.initial_max_stream_data_uni >= 1024);
  CHECK(qxsrvt_cl.qx.peer.initial_max_streams_bidi >= 1);
  h3qxt_end();
}

/* Bare "h3qx" is never served (draft 4: reserved for the RFC): the offer
 * ends in a fatal no_application_protocol alert (120). */
static void test_qxsrv_h3qx_bare_refused(void) {
  static const u8 bare[] = {4, 'h', '3', 'q', 'x'};
  static u8       buf[TLSC_RX_CAP];
  wired_obuf      ob = obuf_of(buf, sizeof buf);
  qxsrv*          q;
  u8              rx[7];
  usz             got = 0;
  i64             fd;
  qxsrvt_h3 = 1;
  q         = qxsrvt_start(0);
  qxsrvt_h3 = 0;
  if (!q) {
    CHECK(0);
    return;
  }
  fd = qxsrvt_connect();
  tlss_fixture_trust(
      wired_span_of(realchain_root_der, sizeof realchain_root_der));
  CHECK(tlsc_start(
      &qxsrvt_cl.tls,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of((const u8*)"example.com", 11),
          QXSRVT_NOW, wired_span_of(bare, sizeof bare)},
      &ob));
  CHECK(tcpc_send(fd, wired_span_of(buf, ob.len)) == (i64)ob.len);
  for (int i = 0; i < 50 && got < sizeof rx; i++) {
    i64 n;
    qxsrv_step(q, &qxsrvt_cfg, H3QXT_T0);
    poll_wait_readable(fd, 20);
    n = tcpc_recv(fd, wired_mspan_of(rx + got, sizeof rx - got));
    got += n > 0 ? (usz)n : 0;
  }
  /* a plaintext alert record, fatal(2), description 120 */
  CHECK(got == sizeof rx && rx[0] == 0x15 && rx[5] == 2 && rx[6] == 120);
  tcpc_close(fd);
  qxsrvt_stop();
}

/* Open a fresh client uni (sid 2), send d, expect the server to close
 * the connection with code. */
static void h3qxt_uni_then_close(wired_span d, int fin, u64 code) {
  qxsrv* q = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, d, fin));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsrvt_cl.code == code);
  h3qxt_end();
}

/* RFC 9114 6.2.1 / RFC 9204 4.2: ending the QPACK encoder stream is a
 * connection error of type H3_CLOSED_CRITICAL_STREAM (0x104). */
static void test_h3qx_fin_on_encoder_stream_closes(void) {
  static const u8 enc[] = {0x02};
  h3qxt_uni_then_close(
      wired_span_of(enc, sizeof enc), 1, H3_CLOSED_CRITICAL_STREAM);
}

/* RFC 9114 6.2.2: a client must not open a push stream (type 0x01):
 * H3_STREAM_CREATION_ERROR (0x103). */
static void test_h3qx_client_push_stream_closes(void) {
  static const u8 push[] = {0x01};
  h3qxt_uni_then_close(
      wired_span_of(push, sizeof push), 0, H3_STREAM_CREATION_ERROR);
}

/* RFC 9204 4.4.1: a Section Acknowledgment (0x80 | 0, stream 0) for a
 * field section this server never sent with a Required Insert Count is
 * QPACK_DECODER_STREAM_ERROR (0x202). */
static void test_h3qx_section_ack_on_decoder_stream_closes(void) {
  static const u8 ack[] = {0x03, 0x80};
  h3qxt_uni_then_close(
      wired_span_of(ack, sizeof ack), 0, QPACK_DECODER_STREAM_ERROR);
}

/* RFC 9114 7.2.1: DATA is not permitted on the control stream:
 * H3_FRAME_UNEXPECTED (0x105). */
static void test_h3qx_data_frame_on_control_closes(void) {
  static const u8 ctrl[] = {0x00, 0x04, 0x00, 0x00, 0x00};
  h3qxt_uni_then_close(
      wired_span_of(ctrl, sizeof ctrl), 0, H3_FRAME_UNEXPECTED);
}

/* RFC 9114 7.2.4: SETTINGS appears exactly once; a second one is
 * H3_FRAME_UNEXPECTED (0x105). */
static void test_h3qx_second_settings_on_control_closes(void) {
  static const u8 ctrl[] = {0x00, 0x04, 0x00, 0x04, 0x00};
  h3qxt_uni_then_close(
      wired_span_of(ctrl, sizeof ctrl), 0, H3_FRAME_UNEXPECTED);
}

/* RFC 9114 7.2.6: GOAWAY after SETTINGS on the control stream is legal
 * and ignored here -- the connection keeps serving. */
static void test_h3qx_goaway_after_settings_ignored(void) {
  static const u8 ctrl[] = {0x00, 0x04, 0x00, 0x07, 0x01, 0x00};
  qxsrv*          q      = h3qxt_up(h3qxt_hello);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl, sizeof ctrl), 0));
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt_handler_hits == 1);
  h3qxt_end();
}

/* RFC 9114 6.2.1: only one control stream; a second is
 * H3_STREAM_CREATION_ERROR (0x103). */
static void test_h3qx_second_control_stream_closes(void) {
  static const u8 ctrl[] = {0x00, 0x04, 0x00};
  qxsrv*          q      = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl, sizeof ctrl), 0));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 6);
  CHECK(q && qxsrvt_cl_stream_send(6, wired_span_of(ctrl, sizeof ctrl), 0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qxsrvt_cl.code == H3_STREAM_CREATION_ERROR);
  h3qxt_end();
}

static int h3qxt_cl_reset(u64 sid) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_reset(&qxsrvt_cl.qx, sid, 0, 0, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

/* The decoder stream (sid 11 -> uni[2]) carries a Stream Cancellation
 * for request stream 0: '01' pattern | sid -> 0x40 (RFC 9204 4.4.2). */
static int h3qxt_cancel_seen(void) {
  return h3qxt.uni_n[2] >= 2 && h3qxt.uni[2][1] == 0x40;
}

/* RFC 9204 4.4.2: resetting a request stream mid-flight drops its slot
 * and queues a QPACK Stream Cancellation on our decoder stream. */
static void test_h3qx_abort_sends_stream_cancellation(void) {
  static const u8 part[] = {0x01, 0x02};
  qxsrv*          q      = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 1) == 0);
  CHECK(q && qxsrvt_cl_stream_send(0, wired_span_of(part, sizeof part), 0));
  CHECK(q && h3qxt_cl_reset(0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_cancel_seen));
  h3qxt_end();
}

/* The request buffer boundary, shared constant H3QX_REQ_BUF: exactly
 * H3QX_REQ_BUF bytes fit; one more sets over (413 at FIN). The transport
 * window equals H3QX_REQ_BUF, so this guard is exercised directly. */
static void test_h3qx_request_at_buffer_boundary_flags_413(void) {
  static h3qx   th;
  static qxconn tqx;
  static u8     big[H3QX_REQ_BUF];
  u8            one = 0;
  h3qx_init(&th, 0, 0);
  h3qx_on_stream(&th, &tqx, 0, wired_span_of(big, sizeof big), 0, 0);
  CHECK(th.reqs[0].used && th.reqs[0].n == H3QX_REQ_BUF);
  CHECK(th.reqs[0].over == 0);
  h3qx_on_stream(&th, &tqx, 0, wired_span_of(&one, 1), 0, 0);
  CHECK(th.reqs[0].over == 1 && th.reqs[0].n == H3QX_REQ_BUF);
}

/* RFC 9000 2.1 orders sids but QMux records may surface a later uni's
 * first bytes first: classification keys each sid's first data. */
static void test_h3qx_uni_streams_out_of_sid_order_classified(void) {
  static h3qx     th;
  static qxconn   tqx;
  static const u8 ctrl[] = {0x00, 0x04, 0x00};
  static const u8 enc[]  = {0x02};
  h3qx_init(&th, 0, 0);
  h3qx_on_stream(&th, &tqx, 6, wired_span_of(ctrl, sizeof ctrl), 0, 0);
  h3qx_on_stream(&th, &tqx, 2, wired_span_of(enc, sizeof enc), 0, 0);
  CHECK(th.ctrl_known && th.ctrl_sid == 6);
  CHECK(th.h3.qenc_rx.stream_id == 2);
}

/* After SETTINGS, a 2000-byte reserved (grease, RFC 9114 7.2.8) frame on
 * the control stream -- larger than H3QX_CTRL_BUF and split across
 * records -- is skipped, and the connection still serves. */
static void test_h3qx_large_grease_frame_on_control_skipped(void) {
  /* type 0x00, SETTINGS(empty), frame type 0x21 len 2000 (0x47 0xd0) */
  static u8  ctrl[6 + 2000] = {0x00, 0x04, 0x00, 0x21, 0x47, 0xd0};
  qxsrv*     q              = h3qxt_up(h3qxt_hello);
  h3req_resp r;
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl, 700), 0));
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl + 700, 700), 0));
  CHECK(
      q && qxsrvt_cl_stream_send(
               2, wired_span_of(ctrl + 1400, sizeof ctrl - 1400), 0));
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3req_resp_parse(wired_span_of(h3qxt.resp, h3qxt.resp_n), &r));
  CHECK(r.headers.n == 3 && r.headers.p[2] == 0xd9);
  CHECK(h3qxt_handler_hits == 1);
  h3qxt_end();
}

/* The skip boundary: a grease frame whose payload is exactly
 * H3QX_CTRL_BUF bytes (512: varint 0x42 0x00) in one record. */
static void test_h3qx_grease_frame_at_buffer_boundary_skipped(void) {
  static u8 ctrl[6 + H3QX_CTRL_BUF] = {0x00, 0x04, 0x00, 0x21, 0x42, 0x00};
  qxsrv*    q                       = h3qxt_up(h3qxt_hello);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl, sizeof ctrl), 0));
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt_handler_hits == 1);
  h3qxt_end();
}

/* RFC 9114 6.2.3: a reserved uni stream opened before the critical ones
 * neither blocks their classification nor eats their stream credit --
 * the advertised uni credit leaves room beyond H3QX_UNIS. */
static void test_h3qx_grease_uni_before_critical_streams(void) {
  static const u8 g[]    = {0x21, 'x'};
  static const u8 ctrl[] = {0x00, 0x04, 0x00};
  static const u8 enc[]  = {0x02};
  static const u8 dec[]  = {0x03};
  qxsrv*          q      = h3qxt_up(h3qxt_hello);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(g, sizeof g), 0));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 6);
  CHECK(q && qxsrvt_cl_stream_send(6, wired_span_of(ctrl, sizeof ctrl), 0));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 10);
  CHECK(q && qxsrvt_cl_stream_send(10, wired_span_of(enc, sizeof enc), 0));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 14);
  CHECK(q && qxsrvt_cl_stream_send(14, wired_span_of(dec, sizeof dec), 0));
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt_handler_hits == 1);
  h3qxt_end();
}

/* Ignorable uni slots recycle at FIN: many short grease streams, then
 * the control stream still classifies. */
static void test_h3qx_grease_uni_slots_recycle(void) {
  static h3qx     th;
  static qxconn   tqx;
  static const u8 g[]    = {0x21};
  static const u8 ctrl[] = {0x00, 0x04, 0x00};
  h3qx_init(&th, 0, 0);
  for (u64 i = 0; i < 10; i++) {
    h3qx_on_stream(&th, &tqx, 2 + 4 * i, wired_span_of(g, sizeof g), 1, 0);
  }
  h3qx_on_stream(&th, &tqx, 42, wired_span_of(ctrl, sizeof ctrl), 0, 0);
  CHECK(th.ctrl_known && th.ctrl_sid == 42);
}

void test_h3qx(void) {
  test_h3qx_settings_on_control_stream();
  test_h3qx_get_handler();
  test_h3qx_get_501_without_http_handler();
  test_h3qx_qpack_insert_then_reference_not_blocked();
  test_h3qx_reference_unreceived_entry_fails();
  test_h3qx_missing_settings_closes();
  test_qxsrv_h3qx_alpn_selected();
  test_qxsrv_h3qx_bare_refused();
  test_h3qx_fin_on_encoder_stream_closes();
  test_h3qx_client_push_stream_closes();
  test_h3qx_section_ack_on_decoder_stream_closes();
  test_h3qx_data_frame_on_control_closes();
  test_h3qx_second_settings_on_control_closes();
  test_h3qx_goaway_after_settings_ignored();
  test_h3qx_second_control_stream_closes();
  test_h3qx_abort_sends_stream_cancellation();
  test_h3qx_request_at_buffer_boundary_flags_413();
  test_h3qx_uni_streams_out_of_sid_order_classified();
  test_h3qx_large_grease_frame_on_control_skipped();
  test_h3qx_grease_frame_at_buffer_boundary_skipped();
  test_h3qx_grease_uni_before_critical_streams();
  test_h3qx_grease_uni_slots_recycle();
}
