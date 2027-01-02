#include "app/http3/h3qx/h3qx.h"

#include "app/http3/request/h3req/reqbuild.h"
#include "app/http3/request/h3req/respparse.h"
#include "app/http3/request/h3reqenc/request_headers.h"
#include "app/qpack/qpack/error.h"
#include "app/qpack/qpack/string.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/varint/varint.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/qmux/rec/qxrec.h"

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
static u8  h3qxt_peer[16]; /* x->peer of the latest call */
static int h3qxt_dynhdr_seen;

static int h3qxt_hello(void* ctx, wired_http_exchange* x) {
  static const u8 hi[] = "hi";
  (void)ctx;
  h3qxt_handler_hits++;
  bytes_memcpy(h3qxt_peer, x->peer.addr, 16);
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
  CHECK(h3qxt_peer[10] == 0xff && h3qxt_peer[12] == 127 && h3qxt_peer[15] == 1);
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

/* RFC 9114 7.2.4: a SETTINGS frame repeating an identifier (0x06 twice)
 * is H3_SETTINGS_ERROR (0x109); 7.2.4.1: so is an HTTP/2 identifier
 * (0x02..0x05, here 0x02 and 0x05). */
static void h3qxt_bad_settings(const u8* ctrl, usz n, u64 code) {
  qxsrv* q = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(ctrl, n), 0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.code == code);
  h3qxt_end();
}

static void test_h3qx_bad_settings_closes(void) {
  static const u8 dup[] = {0x00, 0x04, 0x04, 0x06, 0x01, 0x06, 0x01};
  static const u8 h2a[] = {0x00, 0x04, 0x02, 0x02, 0x00};
  static const u8 h2b[] = {0x00, 0x04, 0x02, 0x05, 0x00};
  h3qxt_bad_settings(dup, sizeof dup, H3_SETTINGS_ERROR);
  h3qxt_bad_settings(h2a, sizeof h2a, H3_SETTINGS_ERROR);
  h3qxt_bad_settings(h2b, sizeof h2b, H3_SETTINGS_ERROR);
}

/* RFC 9114 7.1: a SETTINGS payload ending inside a setting (id 0x06, then
 * 0x40, the first byte of a 2-byte value varint) is H3_FRAME_ERROR
 * (0x106). */
static void test_h3qx_cut_settings_frame_error(void) {
  static const u8 cut[] = {0x00, 0x04, 0x02, 0x06, 0x40};
  h3qxt_bad_settings(cut, sizeof cut, H3_FRAME_ERROR);
}

/* RFC 9114 7.1, 7.2.3/7.2.6/7.2.7: after SETTINGS, a GOAWAY, MAX_PUSH_ID
 * or CANCEL_PUSH payload that is not exactly one varint is H3_FRAME_ERROR
 * (0x106): one varint short of its length (0x00 in 2 bytes), a varint
 * overrunning it (0x40 opens a 2-byte varint in 1), or longer than any
 * varint (9 bytes). */
static void test_h3qx_ctrl_varint_frame_error(void) {
  static const u8 goaway_short[] = {0x00, 0x04, 0x00, 0x07, 0x02, 0x00, 0x00};
  static const u8 maxpush_over[] = {0x00, 0x04, 0x00, 0x0d, 0x01, 0x40};
  static const u8 cancel_long[]  = {0x00, 0x04, 0x00, 0x03, 0x09, 0, 0,
                                    0,    0,    0,    0,    0,    0, 0};
  h3qxt_bad_settings(goaway_short, sizeof goaway_short, H3_FRAME_ERROR);
  h3qxt_bad_settings(maxpush_over, sizeof maxpush_over, H3_FRAME_ERROR);
  h3qxt_bad_settings(cancel_long, sizeof cancel_long, H3_FRAME_ERROR);
}

/* RFC 9114 7.2.3: h3qx never sends PUSH_PROMISE, so a well-formed
 * CANCEL_PUSH (push ID 0) names an unpromised push: H3_ID_ERROR (0x108). */
static void test_h3qx_cancel_push_id_error(void) {
  static const u8 cancel[] = {0x00, 0x04, 0x00, 0x03, 0x01, 0x00};
  h3qxt_bad_settings(cancel, sizeof cancel, H3_ID_ERROR);
}

/* RFC 9114 5.2: a GOAWAY id larger than an earlier one (4, then 8), and
 * 7.2.7: a MAX_PUSH_ID smaller than an earlier one (8, then 4), are
 * H3_ID_ERROR (0x108). */
static void test_h3qx_goaway_max_push_id_order(void) {
  static const u8 goaway_up[]  = {0x00, 0x04, 0x00, 0x07, 0x01,
                                  0x04, 0x07, 0x01, 0x08};
  static const u8 maxpush_dn[] = {0x00, 0x04, 0x00, 0x0d, 0x01,
                                  0x08, 0x0d, 0x01, 0x04};
  h3qxt_bad_settings(goaway_up, sizeof goaway_up, H3_ID_ERROR);
  h3qxt_bad_settings(maxpush_dn, sizeof maxpush_dn, H3_ID_ERROR);
}

/* A MAX_PUSH_ID whose head and payload byte arrive in separate sends is
 * buffered whole: no close, requests still served, and its value (8) is
 * applied -- a later MAX_PUSH_ID 4 is H3_ID_ERROR (RFC 9114 7.2.7). */
static void test_h3qx_split_max_push_id(void) {
  static const u8 head[]  = {0x00, 0x04, 0x00, 0x0d, 0x01};
  static const u8 body[]  = {0x08};
  static const u8 lower[] = {0x0d, 0x01, 0x04};
  qxsrv*          q       = h3qxt_up(h3qxt_hello);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(head, sizeof head), 0));
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(body, sizeof body), 0));
  CHECK(q && h3qxt_send_get());
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt_handler_hits == 1);
  CHECK(qxsrvt_cl.closed_at == 0);
  CHECK(q && qxsrvt_cl_stream_send(2, wired_span_of(lower, sizeof lower), 0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.code == H3_ID_ERROR);
  h3qxt_end();
}

/* RFC 9114 6.2.1: a first frame that is not SETTINGS is
 * H3_MISSING_SETTINGS even when it is larger than H3QX_CTRL_BUF (here a
 * 600-byte GOAWAY, varint 0x42 0x58, in one chunk). */
static void test_h3qx_big_first_frame_missing_settings(void) {
  static u8 badctrl[4 + 600] = {0x00, 0x07, 0x42, 0x58};
  qxsrv*    q                = h3qxt_up(0);
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 2);
  CHECK(
      q && qxsrvt_cl_stream_send(2, wired_span_of(badctrl, sizeof badctrl), 0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.code == H3_MISSING_SETTINGS);
  h3qxt_end();
}

/* Every pooled h3qx taken: the next h3qx connection is refused with
 * H3_REQUEST_REJECTED (0x010b) and its slot drains. The owners are the
 * last, never-used slot (free, gen 0), so the pool stays live. */
static void test_qxsrv_h3_pool_full_rejects(void) {
  qxsrv* q;
  qxsrvt_h3 = 1;
  q         = qxsrvt_start(0);
  CHECK(q != 0);
  if (!q) {
    h3qxt_end();
    return;
  }
  for (usz i = 0; i < QXSRV_H3_CONNS; i++) {
    qxsrv_h3_pool[i].owner = &q->conns[QXSRV_MAX_CONNS - 1];
    qxsrv_h3_pool[i].gen   = q->conns[QXSRV_MAX_CONNS - 1].sess.gen;
  }
  qxsrvt_cl_alpn = wired_span_of(h3qxt_alpn, sizeof h3qxt_alpn);
  CHECK(qxsrvt_cl_new(q, H3QXT_T0, 0));
  CHECK(qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.code == H3_REQUEST_REJECTED);
  CHECK(qxsrvt_count(q, QXSRV_DRAIN) == 1);
  bytes_memset(qxsrv_h3_pool, 0, sizeof qxsrv_h3_pool);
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

/* An empty first delivery on a uni stream claims nothing: the type byte
 * and SETTINGS that follow still classify it (RFC 9114 6.2). */
static void test_h3qx_uni_empty_first_then_control(void) {
  static h3qx     th;
  static qxconn   tqx;
  static const u8 ctrl[] = {0x00, 0x04, 0x00};
  h3qx_init(&th, 0, 0);
  h3qx_on_stream(&th, &tqx, 2, wired_span_of(0, 0), 0, 0);
  h3qx_on_stream(&th, &tqx, 2, wired_span_of(ctrl, sizeof ctrl), 0, 0);
  CHECK(th.ctrl_known && th.ctrl_sid == 2 && th.ctrl_seq.settings_done);
}

/* A unit server: qxconn + h3qx without sockets; the client's parameters
 * set the response credit (initial_max_stream_data_bidi_local). Stream
 * data reaches h3qx through qxconn's on_stream, output to h3qxt_uo. */
static h3qx        h3qxt_uh;
static qxconn      h3qxt_us;
static u8          h3qxt_ub[QXREC_BUF];
static wired_obuf* h3qxt_uo;

static void h3qxt_nop_stream(void* ctx, u64 sid, wired_span d, int fin) {
  (void)ctx;
  h3qx_on_stream(&h3qxt_uh, &h3qxt_us, sid, d, fin, h3qxt_uo);
}
static void h3qxt_nop_code(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}
static void h3qxt_nop_dgram(void* ctx, wired_span d) { (void)ctx, (void)d; }
static void h3qxt_nop_ready(void* ctx) { (void)ctx; }
static void h3qxt_nop_close(void* ctx, int cause, u64 code, wired_span r) {
  (void)ctx, (void)cause, (void)code, (void)r;
}
static const qxconn_ev h3qxt_nop_ev = {
    h3qxt_nop_stream, h3qxt_nop_code,  h3qxt_nop_code,
    h3qxt_nop_dgram,  h3qxt_nop_ready, h3qxt_nop_close,
};

static qxtp h3qxt_unit_tp(u64 bidi_local) {
  qxtp tp = {
      .initial_max_data                    = 1u << 20,
      .initial_max_stream_data_bidi_local  = bidi_local,
      .initial_max_stream_data_bidi_remote = H3QX_REQ_BUF,
      .initial_max_stream_data_uni         = 4096,
      .initial_max_streams_bidi            = H3QX_REQS,
      .initial_max_streams_uni             = 8,
      .max_record_size                     = QXREC_MAX,
  };
  return tp;
}

static void h3qxt_unit(u64 bidi_local) {
  qxtp       local = h3qxt_unit_tp(H3QX_REQ_BUF);
  qxtp       peer  = h3qxt_unit_tp(bidi_local);
  wired_obuf o     = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  u8         f[256];
  wired_obuf fo = obuf_of(f, sizeof f);
  qxconn_init(&h3qxt_us, 1, &local, &h3qxt_nop_ev, 0, 0, 0);
  qxconn_start(&h3qxt_us, &o);
  qxtp_put_frame(&fo, &peer);
  qxconn_on_record(&h3qxt_us, wired_span_of(fo.p, fo.len), &o, 1);
  h3qx_init(&h3qxt_uh, h3qxt_hello, 0);
  h3qx_start(&h3qxt_uh, &h3qxt_us, 0, &o);
}

/* The bytes of a plain GET request stream. */
static wired_span h3qxt_get_bytes(void) {
  static u8        fs[256];
  static u8        req[512];
  wired_obuf       fso = obuf_of(fs, sizeof fs);
  wired_obuf       ro  = obuf_of(req, sizeof req);
  h3req_headers_in in  = {
      wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"example.com", 11)};
  h3req_enc_method(wired_span_of((const u8*)"GET", 3), &in, &fso);
  h3req_build(wired_span_of(fso.p, fso.len), wired_span_of(0, 0), &ro);
  return wired_span_of(ro.p, ro.len);
}

/* A whole GET on request stream sid, through qxconn, output to out. */
static void h3qxt_unit_get(u64 sid, wired_obuf* out) {
  static u8    rec[1024];
  wired_span   g = h3qxt_get_bytes();
  stream_frame f = {sid, 0, g.n, g.p, 1};
  h3qxt_uo       = out;
  qxconn_on_record(
      &h3qxt_us, wired_span_of(rec, frame_put_stream(rec, sizeof rec, &f)), out,
      1);
}

/* One STREAM frame (types 0x08-0x0f, RFC 9000 19.8) on sid. */
static int h3qxt_is_stream(const u8* p, usz n, u64 sid, stream_frame* f) {
  return n && (p[0] & 0xf8) == 0x08 && frame_get_stream(p, n, f) &&
         f->stream_id == sid;
}

/* The first STREAM frame on sid in o, with its fin. */
static int h3qxt_stream_in(const wired_obuf* o, u64 sid, int* fin) {
  usz off = 0;
  while (off < o->len) {
    u64          n  = 0;
    stream_frame f  = {0};
    usz          at = off;
    varint_take(wired_span_of(o->p, o->len), &at, &n);
    off = at + (usz)n;
    if (h3qxt_is_stream(o->p + at, (usz)n, sid, &f)) {
      *fin = f.fin;
      return 1;
    }
  }
  return 0;
}

/* Append the data of every STREAM frame on sid in o to *acc (in order);
 * fin set when one carries FIN. */
typedef struct {
  u8  p[1024];
  usz n;
  int fin;
} h3qxt_acc;

static void h3qxt_take(const wired_obuf* o, u64 sid, h3qxt_acc* acc) {
  usz off = 0;
  while (off < o->len) {
    u64          n  = 0;
    stream_frame f  = {0};
    usz          at = off;
    varint_take(wired_span_of(o->p, o->len), &at, &n);
    off = at + (usz)n;
    if (h3qxt_is_stream(o->p + at, (usz)n, sid, &f) && f.offset == acc->n &&
        acc->n + f.length <= sizeof acc->p) {
      bytes_memcpy(acc->p + acc->n, f.data, f.length);
      acc->n += f.length;
      acc->fin |= f.fin;
    }
  }
}

/* The client raises request stream 0's window to max. */
static void h3qxt_unit_msd(u64 max, wired_obuf* o) {
  static u8         b[32];
  stream_data_frame m = {0, max};
  qxconn_on_record(
      &h3qxt_us, wired_span_of(b, max_stream_data_encode(b, sizeof b, &m)), o,
      2);
}

/* A response larger than the client's window goes out as the credit
 * allows: the client raises its window only by what it received, and the
 * whole response arrives in order with FIN on the last piece. */
static void test_h3qx_response_follows_credit(void) {
  static h3qxt_acc ref;
  static h3qxt_acc got;
  wired_obuf       o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  ref                = (h3qxt_acc){0};
  got                = (h3qxt_acc){0};
  h3qxt_unit(4096);
  h3qxt_unit_get(0, &o);
  h3qxt_take(&o, 0, &ref);
  h3qxt_handler_hits = 0;
  h3qxt_unit(4);
  o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qxt_unit_get(0, &o);
  h3qxt_take(&o, 0, &got);
  CHECK(qxconn_state(&h3qxt_us) == QXCONN_ST_OPEN && got.n == 4);
  for (int i = 0; i < 64 && !got.fin; i++) {
    o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
    h3qxt_unit_msd(got.n + 4, &o);
    h3qx_tick(&h3qxt_uh, &h3qxt_us, &o);
    h3qxt_take(&o, 0, &got);
  }
  CHECK(ref.fin && got.fin && got.n == ref.n && ref.n > 4);
  CHECK(
      bytes_span_eq(wired_span_of(got.p, got.n), wired_span_of(ref.p, ref.n)));
  CHECK(!h3qxt_uh.reqs[0].used && h3qxt_handler_hits == 1);
}

/* RFC 9000 3.5: STOP_SENDING before any request byte; the request that
 * follows never reaches the handler. */
static void test_h3qx_request_after_stop_not_served(void) {
  static u8          b[16];
  stop_sending_frame ss = {0, H3_REQUEST_CANCELLED};
  wired_obuf         o  = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qxt_unit(4096);
  h3qxt_handler_hits = 0;
  qxconn_on_record(
      &h3qxt_us, wired_span_of(b, stop_sending_encode(b, sizeof b, &ss)), &o,
      1);
  h3qxt_unit_get(0, &o);
  CHECK(h3qxt_handler_hits == 0 && !h3qxt_uh.reqs[0].used);
  CHECK(qxconn_state(&h3qxt_us) == QXCONN_ST_OPEN);
}

/* Two requests in one step while the ring holds one response: both are
 * answered, the second on the next tick. */
static void test_h3qx_two_requests_partly_full_ring(void) {
  wired_obuf o   = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  int        fin = 0;
  usz        one;
  h3qxt_handler_hits = 0;
  h3qxt_unit(4096);
  h3qxt_unit_get(0, &o);
  one = o.len;
  h3qxt_unit(4096);
  o = obuf_of(h3qxt_ub, one);
  h3qxt_unit_get(0, &o);
  h3qxt_unit_get(4, &o);
  CHECK(qxconn_state(&h3qxt_us) == QXCONN_ST_OPEN);
  CHECK(h3qxt_stream_in(&o, 0, &fin) && fin && !h3qxt_stream_in(&o, 4, &fin));
  o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qx_tick(&h3qxt_uh, &h3qxt_us, &o);
  CHECK(h3qxt_stream_in(&o, 4, &fin) && fin && h3qxt_handler_hits == 3);
}

/* A complete request whose response waits for credit: STOP_SENDING
 * frees its slot at once (RFC 9000 3.5). */
static void test_h3qx_stop_drops_pending_response(void) {
  wired_obuf o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qxt_unit(4);
  h3qxt_unit_get(0, &o);
  CHECK(h3qxt_uh.reqs[0].used);
  h3qx_stop(&h3qxt_uh, 0);
  CHECK(!h3qxt_uh.reqs[0].used);
}

/* Records in o that start with STREAM_DATA_BLOCKED (RFC 9000 19.13). */
static int h3qxt_sblk_count(const wired_obuf* o) {
  usz off = 0;
  int k   = 0;
  while (off < o->len) {
    u64 n  = 0;
    usz at = off;
    varint_take(wired_span_of(o->p, o->len), &at, &n);
    off = at + (usz)n;
    k += n && o->p[at] == FRAME_STREAM_DATA_BLOCKED;
  }
  return k;
}

/* RFC 9000 4.1: a response with no stream credit at all sends
 * STREAM_DATA_BLOCKED once (no data), and goes out once credit comes. */
static void test_h3qx_zero_window_sends_blocked(void) {
  static h3qxt_acc got;
  wired_obuf       o   = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  int              fin = 0;
  got                  = (h3qxt_acc){0};
  h3qxt_unit(0);
  h3qxt_unit_get(0, &o);
  CHECK(h3qxt_sblk_count(&o) == 1 && !h3qxt_stream_in(&o, 0, &fin));
  o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qx_tick(&h3qxt_uh, &h3qxt_us, &o);
  CHECK(h3qxt_sblk_count(&o) == 0 && !h3qxt_stream_in(&o, 0, &fin));
  o = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qxt_unit_msd(4096, &o);
  h3qx_tick(&h3qxt_uh, &h3qxt_us, &o);
  h3qxt_take(&o, 0, &got);
  CHECK(got.fin && got.n > 0 && !h3qxt_uh.reqs[0].used);
}

static int h3qxt_cl_stop(u64 sid) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_stop(&qxsrvt_cl.qx, sid, H3_REQUEST_CANCELLED, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

static int h3qxt_cl_was_reset(void) { return qxsrvt_cl.resets == 1; }

/* RFC 9000 3.5: STOP_SENDING on a request still arriving is answered with
 * RESET_STREAM; its rest is never served and the connection serves on. */
static void test_qxsrv_h3qx_stop_sending_request(void) {
  qxsrv*     q   = h3qxt_up(h3qxt_hello);
  wired_span get = h3qxt_get_bytes();
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 1) == 0);
  CHECK(q && qxsrvt_cl_stream_send(0, wired_span_of(get.p, 3), 0));
  CHECK(q && h3qxt_cl_stop(0));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_cl_was_reset));
  CHECK(q && qxsrvt_cl_stream_send(0, wired_span_of(get.p + 3, get.n - 3), 1));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 1) == 4);
  CHECK(q && qxsrvt_cl_stream_send(4, get, 1));
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_resp_done));
  CHECK(h3qxt_handler_hits == 1 && !h3qxt_closed());
  h3qxt_end();
}

/* Shutdown closes an h3qx connection with H3_NO_ERROR (RFC 9114 8.1). */
static void test_qxsrv_h3qx_shutdown_h3_no_error(void) {
  qxsrv* q = h3qxt_up(h3qxt_hello);
  CHECK(q != 0);
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  CHECK(q && qxsrvt_until(q, H3QXT_T0, TLSC_RX_CAP, h3qxt_closed));
  CHECK(qxsrvt_cl.code == H3_NO_ERROR);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  h3qxt_end();
}

/* The request buffer boundary, shared constant H3QX_REQ_BUF: exactly
 * H3QX_REQ_BUF bytes fit; one more sets over (413 at FIN). The transport
 * window equals H3QX_REQ_BUF, so this guard is exercised directly. */
static void test_h3qx_request_at_buffer_boundary_flags_413(void) {
  static u8    big[H3QX_REQ_BUF];
  static u8    rec[16];
  u8           one = 0;
  stream_frame f   = {0, 0, 0, big, 0};
  wired_obuf   o   = obuf_of(h3qxt_ub, sizeof h3qxt_ub);
  h3qxt_unit(4096); /* qxconn knows stream 0 from an empty STREAM frame */
  h3qxt_uo = &o;
  qxconn_on_record(
      &h3qxt_us, wired_span_of(rec, frame_put_stream(rec, sizeof rec, &f)), &o,
      1);
  h3qx_on_stream(&h3qxt_uh, &h3qxt_us, 0, wired_span_of(big, sizeof big), 0, 0);
  CHECK(h3qxt_uh.reqs[0].used && h3qxt_uh.reqs[0].n == H3QX_REQ_BUF);
  CHECK(h3qxt_uh.reqs[0].over == 0);
  h3qx_on_stream(&h3qxt_uh, &h3qxt_us, 0, wired_span_of(&one, 1), 0, 0);
  CHECK(h3qxt_uh.reqs[0].over == 1 && h3qxt_uh.reqs[0].n == H3QX_REQ_BUF);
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
  test_h3qx_ctrl_varint_frame_error();
  test_h3qx_cancel_push_id_error();
  test_h3qx_goaway_max_push_id_order();
  test_h3qx_split_max_push_id();
  test_h3qx_second_control_stream_closes();
  test_h3qx_abort_sends_stream_cancellation();
  test_h3qx_request_at_buffer_boundary_flags_413();
  test_h3qx_uni_streams_out_of_sid_order_classified();
  test_h3qx_large_grease_frame_on_control_skipped();
  test_h3qx_big_first_frame_missing_settings();
  test_h3qx_bad_settings_closes();
  test_h3qx_cut_settings_frame_error();
  test_qxsrv_h3_pool_full_rejects();
  test_h3qx_grease_frame_at_buffer_boundary_skipped();
  test_h3qx_grease_uni_before_critical_streams();
  test_h3qx_grease_uni_slots_recycle();
  test_h3qx_uni_empty_first_then_control();
  test_h3qx_response_follows_credit();
  test_h3qx_request_after_stop_not_served();
  test_h3qx_two_requests_partly_full_ring();
  test_h3qx_stop_drops_pending_response();
  test_h3qx_zero_window_sends_blocked();
  test_qxsrv_h3qx_stop_sending_request();
  test_qxsrv_h3qx_shutdown_h3_no_error();
}
