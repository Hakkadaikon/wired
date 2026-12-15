#include "app/http3/core/h3/settings_check.h"
#include "app/http3/core/h3settings/settings_build.h"
#include "app/http3/h3qx/h3qx.h"
#include "app/http3/request/h3req/reqbuild.h"
#include "app/http3/request/h3req/respparse.h"
#include "app/http3/request/h3reqenc/header_encode.h"
#include "app/http3/request/h3reqenc/pseudo_encode.h"
#include "app/moqt/qraw/moqrawio.h"
#include "app/moqt/run/moqtrun.h"
#include "app/moqt/sess/moqsess.h"
#include "app/moqt/ver/moqver.h"
#include "app/moqt_setup_fixture.h"
#include "app/qpack/qpack/static_table.h"
#include "app/qpack/qpack/string.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"
#include "common/bytes/varint/varint.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/qmux/conn/qxconn_impl.h"
#include "transport/qmux/rec/qxrec.h"

/* WebTransport over HTTP/3 over QMux (draft-ietf-webtrans-http3-17,
 * RFC 9220, RFC 9297, draft-kazuho-httpbis-http3-over-qmux-00): a
 * tlsc + qxconn h3qx-02 client over loopback does the Extended CONNECT,
 * and the server's wt_on_* callbacks behave as on QUIC. */

#define H3QXW_T0 1000

/* The WT uni stream signal varint(0x54) + varint(session id 0)
 * (draft-ietf-webtrans-http3-17 4.3). */
static const u8 h3qxw_sig_uni[] = {0x40, 0x54, 0x00};

/* What the client saw: the server control stream (sid 3), the CONNECT
 * response (sid 0), the answer on request stream 4, later server uni
 * streams (sid >= 15), server bidi streams (sid & 3 == 1), datagrams. */
static struct {
  u8  ctrl[128];
  usz ctrl_n;
  u8  resp[512];
  usz resp_n;
  int resp_fin;
  u8  resp4[512];
  usz resp4_n;
  int resp4_fin;
  u8  suni[64];
  usz suni_n;
  u8  sbidi[64];
  usz sbidi_n;
  u8  dg[32];
  usz dg_n;
  int dgrams;
} h3qxw_cl;

/* What the server callbacks saw. */
static struct {
  int               sessions;
  wired_wt_session* sess;
  int               raw; /* wired_server_session_is_raw at on_session */
  u8                proto[32];
  usz               proto_n;
  u8                path[32];
  usz               path_n;
  int               streams;
  u64               str_sid;
  u8                str[64];
  usz               str_n;
  int               str_fin;
  int               resets; /* wt_on_stream_reset calls */
  u64               rst_sid;
  int               rst_mapped;
  u32               rst_app;
  int               closes; /* wt_on_session_close calls */
  int               dgrams; /* wt_on_datagram calls */
  u8                dg[32];
  usz               dg_n;
} h3qxw;

static void h3qxw_take(u8* buf, usz cap, usz* n, wired_span d) {
  usz k = (usz)u64_min(d.n, cap - *n);
  bytes_memcpy(buf + *n, d.p, k);
  *n += k;
}

static void h3qxw_hook(u64 sid, wired_span d, int fin) {
  if (sid == 3) {
    h3qxw_take(h3qxw_cl.ctrl, sizeof h3qxw_cl.ctrl, &h3qxw_cl.ctrl_n, d);
  }
  if (sid == 0) {
    h3qxw_take(h3qxw_cl.resp, sizeof h3qxw_cl.resp, &h3qxw_cl.resp_n, d);
    h3qxw_cl.resp_fin |= fin;
  }
  if (sid == 4) {
    h3qxw_take(h3qxw_cl.resp4, sizeof h3qxw_cl.resp4, &h3qxw_cl.resp4_n, d);
    h3qxw_cl.resp4_fin |= fin;
  }
  if ((sid & 3) == 3 && sid >= 15) {
    h3qxw_take(h3qxw_cl.suni, sizeof h3qxw_cl.suni, &h3qxw_cl.suni_n, d);
  }
  if ((sid & 3) == 1) {
    h3qxw_take(h3qxw_cl.sbidi, sizeof h3qxw_cl.sbidi, &h3qxw_cl.sbidi_n, d);
  }
}

static void h3qxw_dg_hook(wired_span d) {
  h3qxw_cl.dgrams++;
  h3qxw_cl.dg_n = (usz)u64_min(d.n, sizeof h3qxw_cl.dg);
  bytes_memcpy(h3qxw_cl.dg, d.p, h3qxw_cl.dg_n);
}

static void h3qxw_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol) {
  (void)ctx;
  h3qxw.sessions++;
  h3qxw.sess    = s;
  h3qxw.raw     = wired_server_session_is_raw(s);
  h3qxw.proto_n = (usz)u64_min(protocol.n, sizeof h3qxw.proto);
  bytes_memcpy(h3qxw.proto, protocol.p, h3qxw.proto_n);
  h3qxw.path_n = (usz)u64_min(path.n, sizeof h3qxw.path);
  bytes_memcpy(h3qxw.path, path.p, h3qxw.path_n);
}

static void h3qxw_reset(
    void* ctx, wired_wt_session* s, u64 sid, int mapped, u32 app) {
  (void)ctx, (void)s;
  h3qxw.resets++;
  h3qxw.rst_sid    = sid;
  h3qxw.rst_mapped = mapped;
  h3qxw.rst_app    = app;
}

static void h3qxw_closed(void* ctx, wired_wt_session* s) {
  (void)ctx, (void)s;
  h3qxw.closes++;
}

static void h3qxw_dgram(void* ctx, wired_wt_session* s, wired_span d) {
  (void)ctx, (void)s;
  h3qxw.dgrams++;
  h3qxw.dg_n = (usz)u64_min(d.n, sizeof h3qxw.dg);
  bytes_memcpy(h3qxw.dg, d.p, h3qxw.dg_n);
}

static void h3qxw_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  (void)ctx, (void)s;
  h3qxw.streams++;
  h3qxw.str_sid = sid;
  h3qxw.str_n   = (usz)u64_min(d.n, sizeof h3qxw.str);
  bytes_memcpy(h3qxw.str, d.p, h3qxw.str_n);
  h3qxw.str_fin = fin;
}

static const u8 h3qxw_alpn[] = {7, 'h', '3', 'q', 'x', '-', '0', '2'};

static wired_span h3qxw_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* A started TCP side with qmux_h3, WT callbacks registered and an open
 * h3qx-02 client. on_session: 0 picks the logging shim above. */
static qxsrv* h3qxw_up_cb(wired_wt_on_session on_session, void* ctx) {
  qxsrv* q;
  qxsrvt_h3 = 1;
  bytes_memset(&h3qxw_cl, 0, sizeof h3qxw_cl);
  bytes_memset(&h3qxw, 0, sizeof h3qxw);
  qxsrvt_cl_alpn        = wired_span_of(h3qxw_alpn, sizeof h3qxw_alpn);
  qxsrvt_cl_stream_hook = h3qxw_hook;
  qxsrvt_cl_dgram_hook  = h3qxw_dg_hook;
  q                     = qxsrvt_start(0);
  if (!q) {
    return 0;
  }
  qxsrvt_cfg.wt_on_session       = on_session ? on_session : h3qxw_session;
  qxsrvt_cfg.wt_session_ctx      = ctx;
  qxsrvt_cfg.wt_on_stream_data   = h3qxw_data;
  qxsrvt_cfg.wt_stream_data_ctx  = 0;
  qxsrvt_cfg.wt_on_stream_reset  = h3qxw_reset;
  qxsrvt_cfg.wt_on_session_close = h3qxw_closed;
  qxsrvt_cfg.wt_on_datagram      = h3qxw_dgram;
  qxsrvt_cfg.wt_protocols        = "moqt-22 moqt-19";
  return qxsrvt_open(q, H3QXW_T0) ? q : 0;
}

static qxsrv* h3qxw_up(void) { return h3qxw_up_cb(0, 0); }

static void h3qxw_end(void) {
  qxsrvt_cl_alpn        = wired_span_of(0, 0);
  qxsrvt_cl_stream_hook = 0;
  qxsrvt_cl_dgram_hook  = 0;
  qxsrvt_cl_reset_hook  = 0;
  qxsrvt_cl_tp          = 0;
  qxsrvt_h3             = 0;
  qxsrvt_end();
}

/* The client's control stream (sid 2) with SETTINGS; dgram picks the
 * SETTINGS_H3_DATAGRAM=1 pair (RFC 9297 2.1.1). */
static int h3qxw_cl_settings(int dgram) {
  static const u8 with[]    = {0x00, 0x04, 0x02, 0x33, 0x01};
  static const u8 without[] = {0x00, 0x04, 0x00};
  wired_span      s         = dgram ? wired_span_of(with, sizeof with)
                                    : wired_span_of(without, sizeof without);
  return qxconn_open(&qxsrvt_cl.qx, 0) == 2 && qxsrvt_cl_stream_send(2, s, 0);
}

/* One header line appended to fso (0 when absent). */
static int h3qxw_hdr(wired_obuf* fso, const char* name, const char* v) {
  wired_obuf lob = obuf_of(fso->p + fso->len, fso->cap - fso->len);
  if (!v) {
    return 1;
  }
  if (!h3req_enc_header(h3qxw_s(name), h3qxw_s(v), &lob)) {
    return 0;
  }
  fso->len += lob.len;
  return 1;
}

/* The bytes of an Extended CONNECT (RFC 9220 3) with :protocol proto;
 * avail rides wt-available-protocols (-17 3.3), origin the Origin header
 * (3.2), each when set. Empty when it does not build. */
static wired_span h3qxw_connect_req(
    const char* proto, const char* avail, const char* origin) {
  static u8       fs[256];
  static u8       req[512];
  wired_obuf      fso = obuf_of(fs, sizeof fs);
  wired_obuf      ro  = obuf_of(req, sizeof req);
  h3req_pseudo_in pin = {
      h3qxw_s("CONNECT"), h3qxw_s("https"), h3qxw_s("example.com"),
      h3qxw_s("/chat"), h3qxw_s(proto)};
  if (!h3req_enc_pseudo(&pin, &fso) ||
      !h3qxw_hdr(&fso, "wt-available-protocols", avail) ||
      !h3qxw_hdr(&fso, "origin", origin)) {
    return wired_span_of(0, 0);
  }
  if (!h3req_build(wired_span_of(fso.p, fso.len), wired_span_of(0, 0), &ro)) {
    return wired_span_of(0, 0);
  }
  return wired_span_of(ro.p, ro.len);
}

/* That CONNECT on client bidi sid, no FIN. */
static int h3qxw_cl_connect_on(
    u64 sid, const char* proto, const char* avail, const char* origin) {
  wired_span r = h3qxw_connect_req(proto, avail, origin);
  return r.n && qxconn_open(&qxsrvt_cl.qx, 1) == (i64)sid &&
         qxsrvt_cl_stream_send(sid, r, 0);
}

static int h3qxw_cl_connect(const char* avail) {
  return h3qxw_cl_connect_on(0, "webtransport", avail, 0);
}

static int h3qxw_has_session(void) { return h3qxw.sessions == 1; }

static int h3qxw_got_resp(void) { return h3qxw_cl.resp_n >= 4; }

static int h3qxw_ctrl_ready(void) { return h3qxw_cl.ctrl_n >= 4; }

/* The value of setting id in the server's control stream head, 0 when
 * absent (type byte, SETTINGS frame head, then id/value pairs). */
static u64 h3qxw_setting(u64 want) {
  wired_span p   = wired_span_of(h3qxw_cl.ctrl, h3qxw_cl.ctrl_n);
  usz        off = 1; /* stream type 0x00 */
  u64        t = 0, len = 0, id = 0, v = 0;
  if (!varint_take(p, &off, &t) || !varint_take(p, &off, &len) || t != 0x04) {
    return 0;
  }
  while (varint_take(p, &off, &id) && varint_take(p, &off, &v)) {
    if (id == want) {
      return v;
    }
  }
  return 0;
}

/* The client's SETTINGS plus the Extended CONNECT, run until pred. */
static int h3qxw_connect_until(qxsrv* q, int dgram, qxsrvt_pred pred) {
  if (!h3qxw_cl_settings(dgram) || !h3qxw_cl_connect("\"moqt-22\"")) {
    return 0;
  }
  return qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, pred);
}

/* draft-ietf-webtrans-http3-17 7.1 / RFC 9220 3 / RFC 9297 2.1.1: with
 * wt_on_session registered the SETTINGS advertise WT_ENABLED,
 * ENABLE_CONNECT_PROTOCOL and H3_DATAGRAM, all 1. */
static void test_h3qx_wt_settings(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_ctrl_ready));
  CHECK(h3qxw_setting(H3_SETTINGS_WT_ENABLED_D17) == 1);
  CHECK(h3qxw_setting(0x08) == 1); /* ENABLE_CONNECT_PROTOCOL, RFC 9220 3 */
  CHECK(h3qxw_setting(H3_SETTING_H3_DATAGRAM) == 1);
  h3qxw_end();
}

/* The :status of a response held in buf: an Indexed Field Line into the
 * static table (RFC 9204 4.5.2; 6-bit index, one continuation byte), or
 * a Literal Field Line with the static :status name (index 24: 0x5f
 * 0x09) and three literal digits; 0 when absent or unparseable. */
static u16 h3qxw_digits(const char* v) {
  if (!v || wired_cstr_len(v) != 3) {
    return 0;
  }
  return (u16)((v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0'));
}

static u16 h3qxw_indexed(const u8* p, usz n) {
  usz         idx = p[0] & 0x3f;
  const char* nm  = 0;
  const char* v   = 0;
  if (idx == 0x3f && n > 1) {
    idx += p[1];
  }
  if (!qpack_static_get(idx, &nm, &v)) {
    return 0;
  }
  return h3qxw_digits(v);
}

static u16 h3qxw_status_in(const u8* buf, usz len) {
  h3req_resp r = {0};
  u8         v[8];
  wired_obuf vo = obuf_of(v, sizeof v - 1);
  if (!h3req_resp_parse(wired_span_of(buf, len), &r) || r.headers.n < 3) {
    return 0;
  }
  if ((r.headers.p[2] & 0xc0) == 0xc0) {
    return h3qxw_indexed(r.headers.p + 2, r.headers.n - 2);
  }
  if (r.headers.n < 5 || r.headers.p[2] != 0x5f || r.headers.p[3] != 0x09) {
    return 0;
  }
  if (!qpack_string_decode_pfx(
          wired_span_of(r.headers.p + 4, r.headers.n - 4), 7, &vo)) {
    return 0;
  }
  v[vo.len] = 0;
  return h3qxw_digits((const char*)v);
}

static u16 h3qxw_resp_status(void) {
  return h3qxw_status_in(h3qxw_cl.resp, h3qxw_cl.resp_n);
}

/* 1 when the 200's field section carries a Literal Field Line With
 * Literal Name (RFC 9204 4.5.6) wt-protocol: want. */
static int h3qxw_resp_wt_protocol_is(const char* want) {
  h3req_resp r = {0};
  u8         nv[32];
  usz        used;
  wired_span t;
  wired_obuf nb = obuf_of(nv, sizeof nv);
  if (!h3req_resp_parse(wired_span_of(h3qxw_cl.resp, h3qxw_cl.resp_n), &r) ||
      r.headers.n < 5 || r.headers.p[2] != 0xd9 ||
      (r.headers.p[3] & 0xe0) != 0x20) {
    return 0;
  }
  t    = wired_span_of(r.headers.p + 3, r.headers.n - 3);
  used = qpack_string_decode_pfx(t, 3, &nb);
  if (!used ||
      !bytes_span_eq(wired_span_of(nv, nb.len), h3qxw_s("wt-protocol"))) {
    return 0;
  }
  nb = obuf_of(nv, sizeof nv);
  if (!qpack_string_decode_pfx(wired_span_of(t.p + used, t.n - used), 7, &nb)) {
    return 0;
  }
  return bytes_span_eq(wired_span_of(nv, nb.len), h3qxw_s(want));
}

/* -17 3.4: the 200 carries wt-protocol with the negotiated sf-string, and
 * wt_on_session fires with the token, the :path and is_raw == 0. */
static void test_h3qx_wt_connect_session_cb(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_has_session));
  CHECK(bytes_span_eq(
      wired_span_of(h3qxw.proto, h3qxw.proto_n), h3qxw_s("moqt-22")));
  CHECK(
      bytes_span_eq(wired_span_of(h3qxw.path, h3qxw.path_n), h3qxw_s("/chat")));
  CHECK(h3qxw.raw == 0);
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_resp));
  CHECK(h3qxw_resp_status() == 200);
  CHECK(h3qxw_resp_wt_protocol_is("\"moqt-22\""));
  h3qxw_end();
}

/* -17 3.2: a client whose SETTINGS lack H3_DATAGRAM=1 gets its CONNECT
 * answered 400 (malformed, RFC 9114 4.1.2) and no session. */
static void test_h3qx_wt_client_without_dgram_rejected(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 0, h3qxw_got_resp));
  CHECK(h3qxw.sessions == 0);
  CHECK(h3qxw_resp_status() == 400);
  h3qxw_end();
}

static int h3qxw_got_stream(void) { return h3qxw.streams >= 1; }

/* -17 4.2: a client uni stream opening with varint(0x54) + session id is
 * routed to wt_on_stream_data with the signal stripped, as srvloop
 * delivers it on QUIC. */
static void test_h3qx_wt_uni_stream_signal_routed(void) {
  static const u8 payload[] = {0x40, 0x54, 0x00, 'm', 'o', 'q'};
  qxsrv*          q         = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_has_session));
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 6);
  CHECK(
      q && qxsrvt_cl_stream_send(6, wired_span_of(payload, sizeof payload), 1));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_stream));
  CHECK(h3qxw.str_sid == 6 && h3qxw.str_fin == 1);
  CHECK(bytes_span_eq(
      wired_span_of(h3qxw.str, h3qxw.str_n),
      wired_span_of(payload + 3, sizeof payload - 3)));
  h3qxw_end();
}

/* What the client's on_reset saw for the watched stream. */
static struct {
  u64 sid;
  int seen;
  u64 code;
  u64 rel; /* the slot's Reliable Size at on_reset */
} h3qxw_rst;

static void h3qxw_rst_hook(u64 sid, u64 code) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    qxconn_strm* s = &qxsrvt_cl.qx.strm[i];
    if (s->used && s->id == sid && sid == h3qxw_rst.sid) {
      h3qxw_rst.seen = 1;
      h3qxw_rst.code = code;
      h3qxw_rst.rel  = s->rx_rel;
    }
  }
}

static int h3qxw_cl_reset_seen(void) { return h3qxw_rst.seen; }

/* A WT stream reset goes out as RESET_STREAM_AT (0x24,
 * draft-ietf-quic-reliable-stream-reset-11 4) whose Reliable Size covers
 * the 3-byte stream signal header (draft-ietf-webtrans-http3-17 4.4);
 * only 0x24 carries a Reliable Size, so the client's rx_rel pins the
 * frame type. The code is application error 7 in the WT range (4.4
 * Figure 4: 0x52e4a40fa8db + 7 + 7 / 0x1e = 0x52e4a40fa8e2). */
static void test_h3qx_wt_reset_uses_rsa(void) {
  static const u8 payload[] = {0x40, 0x54, 0x00, 'x'};
  qxsrv*          q         = h3qxw_up();
  i64             sid;
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_has_session));
  CHECK(h3qxw.sess != 0);
  if (!h3qxw.sess) {
    h3qxw_end();
    return;
  }
  sid = wired_server_wt_open_uni_stream(
      h3qxw.sess, wired_span_of(payload, sizeof payload));
  CHECK(sid >= 0 && (sid & 3) == 3);
  bytes_memset(&h3qxw_rst, 0, sizeof h3qxw_rst);
  h3qxw_rst.sid        = (u64)sid;
  qxsrvt_cl_reset_hook = h3qxw_rst_hook;
  CHECK(wired_server_wt_stream_reset(h3qxw.sess, (u64)sid, 7) == 1);
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_cl_reset_seen));
  CHECK(h3qxw_rst.rel == sizeof h3qxw_sig_uni);
  CHECK(h3qxw_rst.code == 0x52e4a40fa8e2ull);
  h3qxw_end();
}

static int h3qxw_got_dgram(void) { return h3qxw_cl.dgrams >= 1; }

/* RFC 9297 2.1: the quarter-stream-id prefix plus the payload must fit
 * one DATAGRAM frame in one record; the largest payload is accepted and
 * one byte more refused. */
static void test_h3qx_wt_datagram_fits_record(void) {
  static u8   big[QXREC_MAX];
  qxsrv*      q = h3qxw_up();
  qxsrv_conn* c;
  usz         max;
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_has_session));
  CHECK(h3qxw.sess != 0);
  if (!h3qxw.sess) {
    h3qxw_end();
    return;
  }
  c   = qxsrvt_slot(q);
  max = c ? qxconn_dgram_max(&c->qx) : 0;
  CHECK(max > 1 && max < sizeof big);
  /* session id 0: a 1-byte quarter-stream-id prefix */
  CHECK(
      wired_server_wt_send_datagram_to(
          h3qxw.sess, wired_span_of(big, max - 1)) == 1);
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_dgram));
  CHECK(qxsrvt_cl.dgrams == 1 && h3qxw_cl.dg_n >= 1);
  CHECK(h3qxw_cl.dg[0] == 0x00); /* varint(session id 0 / 4) */
  CHECK(
      wired_server_wt_send_datagram_to(h3qxw.sess, wired_span_of(big, max)) ==
      0);
  h3qxw_end();
}

static wired_moqt_hub h3qxw_hub;

static void h3qxw_moq_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol) {
  h3qxw_session(0, s, path, protocol);
  wired_moqt_on_session(ctx, s, path, protocol);
}

static int h3qxw_hub_peer(void) { return h3qxw_hub.peers[0].in_use; }

static int h3qxw_hub_established(void) {
  return moqsess_established(&h3qxw_hub.peers[0].sess) && h3qxw_cl.suni_n >= 5;
}

/* MoQT over the WT session through wired_moqraw_io(): the hub's
 * SERVER_SETUP arrives on a server uni stream prefixed with the WT
 * signal (is_raw == 0), and the client's SETUP establishes the session
 * (draft-ietf-moq-transport-22 6.3 over -17 4.3). */
static void test_h3qx_wt_moq_setup(void) {
  u8     msg[16];
  usz    n;
  qxsrv* q;
  wired_moqt_init(&h3qxw_hub, wired_moqraw_io());
  q = h3qxw_up_cb(h3qxw_moq_session, &h3qxw_hub);
  CHECK(q != 0);
  qxsrvt_cfg.wt_stream_data_ctx   = &h3qxw_hub;
  qxsrvt_cfg.wt_on_stream_data    = wired_moqt_on_stream_data;
  qxsrvt_cfg.wt_on_session_close  = wired_moqt_on_session_close;
  qxsrvt_cfg.wt_session_close_ctx = &h3qxw_hub;
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_hub_peer));
  CHECK(h3qxw_hub.peers[0].ver == MOQVER_D22);
  CHECK(h3qxw_hub.peers[0].raw == 0);
  CHECK(h3qxw.raw == 0);
  /* the client's SETUP on its uni control stream, WT signal first */
  bytes_memcpy(msg, h3qxw_sig_uni, sizeof h3qxw_sig_uni);
  n = mtctl_uni_ctl(msg + sizeof h3qxw_sig_uni, 0, 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 0) == 6);
  CHECK(
      q &&
      qxsrvt_cl_stream_send(6, mtctl_span(msg, sizeof h3qxw_sig_uni + n), 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_hub_established));
  /* SERVER_SETUP behind the WT uni signal (wired_moqraw_io's prefix) */
  CHECK(h3qxw_cl.suni_n >= 5);
  CHECK(bytes_span_eq(
      wired_span_of(h3qxw_cl.suni, 3),
      wired_span_of(h3qxw_sig_uni, sizeof h3qxw_sig_uni)));
  CHECK(h3qxw_cl.suni[3] == 0xAF && h3qxw_cl.suni[4] == 0x00);
  h3qxw_end();
}

/* Client-side QMux sends, sealed and queued (qxsrvt_cl_stream_send's
 * shape). */
static int h3qxw_cl_reset(u64 sid, u64 code, u64 rel) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_reset(&qxsrvt_cl.qx, sid, code, rel, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

static int h3qxw_cl_stop(u64 sid, u64 code) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_stop(&qxsrvt_cl.qx, sid, code, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

static int h3qxw_cl_dgram(wired_span d) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_send_dgram(&qxsrvt_cl.qx, d, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

/* A started session, or 0 (the test then ends early). */
static qxsrv* h3qxw_session_up(void) {
  qxsrv* q = h3qxw_up();
  if (!q || !h3qxw_connect_until(q, 1, h3qxw_has_session)) {
    return 0;
  }
  return q;
}

/* Application error 7 in the WebTransport range (-17 4.4 Figure 4:
 * 0x52e4a40fa8db + 7 + 7 / 0x1e). */
#define H3QXW_APP7 0x52e4a40fa8e2ull

static int h3qxw_got_sbidi(void) { return h3qxw_cl.sbidi_n >= 3; }

static int h3qxw_got_reset(void) { return h3qxw.resets >= 1; }

/* -17 4.3: a bidi stream the server opened carries the client's reply
 * back to wt_on_stream_data (HTTP/3 never opens server bidi streams). */
static void test_h3qx_wt_server_bidi_reply(void) {
  static const u8 hello[] = {0x40, 0x41, 0x00, 'h', 'i'};
  qxsrv*          q       = h3qxw_session_up();
  i64             sid     = -1;
  CHECK(q != 0);
  if (q) {
    sid = wired_server_wt_open_bidi_stream(
        h3qxw.sess, wired_span_of(hello, sizeof hello));
  }
  CHECK(sid >= 0 && (sid & 3) == 1);
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_sbidi));
  CHECK(q && qxsrvt_cl_stream_send((u64)sid, h3qxw_s("ok"), 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_stream));
  CHECK(h3qxw.str_sid == (u64)sid);
  CHECK(bytes_span_eq(wired_span_of(h3qxw.str, h3qxw.str_n), h3qxw_s("ok")));
  h3qxw_end();
}

/* -17 4.4: the client resetting a server bidi stream, and its
 * STOP_SENDING on a server uni stream, reach wt_on_stream_reset with
 * the WebTransport code mapped back to application error 7. */
static void test_h3qx_wt_server_stream_resets_reported(void) {
  static const u8 bi[]  = {0x40, 0x41, 0x00, 'b'};
  static const u8 uni[] = {0x40, 0x54, 0x00, 'u'};
  qxsrv*          q     = h3qxw_session_up();
  i64             b     = -1;
  i64             u     = -1;
  CHECK(q != 0);
  if (q) {
    b = wired_server_wt_open_bidi_stream(
        h3qxw.sess, wired_span_of(bi, sizeof bi));
    u = wired_server_wt_open_uni_stream(
        h3qxw.sess, wired_span_of(uni, sizeof uni));
  }
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_sbidi));
  CHECK(q && h3qxw_cl_reset((u64)b, H3QXW_APP7, 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_reset));
  CHECK(h3qxw.rst_sid == (u64)b && h3qxw.rst_mapped && h3qxw.rst_app == 7);
  h3qxw.resets = 0;
  CHECK(q && h3qxw_cl_stop((u64)u, H3QXW_APP7));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_reset));
  CHECK(h3qxw.rst_sid == (u64)u && h3qxw.rst_mapped && h3qxw.rst_app == 7);
  h3qxw_end();
}

static int h3qxw_got_two(void) { return h3qxw.streams >= 2; }

/* -17 4.3/4.4: a client bidi stream opened with 0x41 is routed with the
 * signal stripped; STOP_SENDING on it is reported but keeps its receive
 * side (later data still arrives), RESET_STREAM is reported too. */
static void test_h3qx_wt_client_bidi_stop_then_reset(void) {
  static const u8 open[] = {0x40, 0x41, 0x00, 'a'};
  qxsrv*          q      = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 1) == 4);
  CHECK(q && qxsrvt_cl_stream_send(4, wired_span_of(open, sizeof open), 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_stream));
  CHECK(h3qxw.str_sid == 4 && h3qxw.str_n == 1 && h3qxw.str[0] == 'a');
  CHECK(q && h3qxw_cl_stop(4, H3QXW_APP7));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_reset));
  CHECK(h3qxw.rst_sid == 4 && h3qxw.rst_app == 7);
  CHECK(q && qxsrvt_cl_stream_send(4, h3qxw_s("b"), 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_two));
  CHECK(h3qxw.str_sid == 4 && h3qxw.str_n == 1 && h3qxw.str[0] == 'b');
  h3qxw.resets = 0;
  CHECK(q && h3qxw_cl_reset(4, H3QXW_APP7, 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_reset));
  CHECK(h3qxw.rst_sid == 4 && h3qxw.rst_mapped && h3qxw.rst_app == 7);
  h3qxw_end();
}

static int h3qxw_got_resp4(void) { return h3qxw_cl.resp4_fin; }

/* A request body chunk that happens to start with "@A" (the bytes of the
 * bidi signal varint) stays HTTP/3: only a stream's first bytes are
 * classified. The request is answered (501: no handler) and nothing
 * reaches wt_on_stream_data. */
static void test_h3qx_wt_body_chunk_not_hijacked(void) {
  /* HEADERS: prefix 00 00, :method GET (static 17: 0xd1), :scheme https
   * (23: 0xd7), :path / (1: 0xc1), :authority (name 0: 0x50) "a"; then a
   * DATA head of 3 whose payload is the next chunk (RFC 9204 4.5). */
  static const u8 head[] = {0x01, 0x08, 0x00, 0x00, 0xd1, 0xd7,
                            0xc1, 0x50, 0x01, 'a',  0x00, 0x03};
  static const u8 body[] = {0x40, 0x41, 0x00};
  qxsrv*          q      = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && qxconn_open(&qxsrvt_cl.qx, 1) == 4);
  CHECK(q && qxsrvt_cl_stream_send(4, wired_span_of(head, sizeof head), 0));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(q && qxsrvt_cl_stream_send(4, wired_span_of(body, sizeof body), 1));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_resp4));
  CHECK(h3qxw_status_in(h3qxw_cl.resp4, h3qxw_cl.resp4_n) == 501);
  CHECK(h3qxw.streams == 0);
  h3qxw_end();
}

/* A request stream refused past H3QX_REQS (no slot) is not claimed by
 * a later chunk that starts with "@A": only data at receive offset 0
 * opens a WebTransport stream (-17 4.2). */
static void test_h3qx_wt_rejected_request_chunk_not_claimed(void) {
  static const u8 head[] = {0x01, 0x08, 0x00, 0x00, 0xd1, 0xd7,
                            0xc1, 0x50, 0x01, 'a',  0x00, 0x03};
  static const u8 body[] = {0x40, 0x41, 0x00};
  qxsrv*          q      = h3qxw_session_up();
  u64             sid    = 0;
  CHECK(q != 0);
  for (int i = 0; q && i <= H3QX_REQS; i++) { /* the last has no slot */
    sid += 4;
    CHECK(qxconn_open(&qxsrvt_cl.qx, 1) == (i64)sid);
    CHECK(qxsrvt_cl_stream_send(sid, wired_span_of(head, sizeof head), 0));
  }
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(q && qxsrvt_cl_stream_send(sid, wired_span_of(body, sizeof body), 1));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(h3qxw.streams == 0);
  h3qxw_end();
}

/* -17 3.1: a client whose transport parameters lack
 * max_datagram_frame_size gets 400 and no session, as srvrun_wt_peer_ok
 * refuses it on QUIC. */
static void test_h3qx_wt_client_tp_without_dgram_rejected(void) {
  static qxtp tp;
  qxsrv*      q;
  tp                         = qxsrv_moqt_tp(&qxsrvt_id);
  tp.max_datagram_frame_size = 0;
  qxsrvt_cl_tp               = &tp;
  q                          = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_got_resp));
  CHECK(h3qxw.sessions == 0);
  CHECK(h3qxw_resp_status() == 400);
  h3qxw_end();
}

static void h3qxw_res_404(
    void*                       ctx,
    wired_span                  authority,
    wired_span                  path,
    wired_wt_resource_decision* out) {
  (void)ctx, (void)authority, (void)path;
  out->status = 404;
}

/* -17 3.2: the app's resource check answers instead of a session. */
static void test_h3qx_wt_resource_check_status(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  qxsrvt_cfg.wt_resource_check = h3qxw_res_404;
  CHECK(q && h3qxw_connect_until(q, 1, h3qxw_got_resp));
  CHECK(h3qxw.sessions == 0);
  CHECK(h3qxw_resp_status() == 404);
  CHECK(h3qxw_cl.resp_fin);
  h3qxw_end();
}

static int h3qxw_origin_no(void* ctx, wired_span origin, wired_span auth) {
  (void)ctx, (void)origin, (void)auth;
  return 0;
}

/* -17 3.2: an Origin the app refuses gets 403 and no session. */
static void test_h3qx_wt_origin_refused_403(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  qxsrvt_cfg.wt_origin_check = h3qxw_origin_no;
  CHECK(q && h3qxw_cl_settings(1));
  CHECK(q && h3qxw_cl_connect_on(0, "webtransport", 0, "https://evil.test"));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_resp));
  CHECK(h3qxw.sessions == 0);
  CHECK(h3qxw_resp_status() == 403);
  h3qxw_end();
}

/* One session per connection: a second CONNECT is 429, as QUIC answers
 * a connection with no free session slot. */
static void test_h3qx_wt_second_connect_429(void) {
  qxsrv* q = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_connect_on(4, "webtransport", 0, 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_resp4));
  CHECK(h3qxw_status_in(h3qxw_cl.resp4, h3qxw_cl.resp4_n) == 429);
  CHECK(h3qxw.sessions == 1);
  h3qxw_end();
}

/* RFC 9220 3: an Extended CONNECT naming a protocol the server does not
 * serve is 501. */
static void test_h3qx_wt_unknown_protocol_501(void) {
  qxsrv* q = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_settings(1));
  CHECK(q && h3qxw_cl_connect_on(0, "websocket", 0, 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_resp));
  CHECK(h3qxw_resp_status() == 501);
  CHECK(h3qxw.sessions == 0);
  h3qxw_end();
}

static int h3qxw_cl_closed(void) { return qxsrvt_cl.closed_at != 0; }

/* The client raises CONNECT stream sid's window to max: its own receive
 * limit, then MAX_STREAM_DATA (RFC 9000 19.10) to the server. */
static int h3qxw_cl_msd(u64 sid, u64 max) {
  qxconn_strm*      s = qxconn_strm_find(&qxsrvt_cl.qx, sid);
  stream_data_frame f = {sid, max};
  wired_obuf        o = qxsrvt_cl_pt();
  wired_mspan       m = qxconn_rec_room(&o);
  int ok = s && qxconn_rec_seal(&o, max_stream_data_encode(m.p, m.n, &f));
  if (s) {
    s->rx_max = max;
  }
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

/* With no credit on the CONNECT stream (the client's
 * initial_max_stream_data_bidi_local 0) the 200 waits in its slot, as a
 * plain h3qx response does: no answer, no session, the connection open.
 * Once MAX_STREAM_DATA arrives the 200 goes out (no FIN, RFC 9220 3) and
 * only then wt_on_session runs, once (-17 3.3). */
static void test_h3qx_wt_200_waits_for_credit(void) {
  static qxtp tp;
  qxsrv*      q;
  tp                                    = qxsrv_moqt_tp(&qxsrvt_id);
  tp.initial_max_stream_data_bidi_local = 0;
  qxsrvt_cl_tp                          = &tp;
  q                                     = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_settings(1) && h3qxw_cl_connect("\"moqt-22\""));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 8);
  CHECK(h3qxw.sessions == 0 && h3qxw_cl.resp_n == 0 && !h3qxw_cl_closed());
  CHECK(q && h3qxw_cl_msd(0, 4096));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_has_session));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(h3qxw_resp_status() == 200 && !h3qxw_cl.resp_fin);
  CHECK(h3qxw.sessions == 1 && h3qxw.closes == 0 && !h3qxw_cl_closed());
  h3qxw_end();
}

/* How the client ends the CONNECT stream: FIN, RESET_STREAM or
 * STOP_SENDING (RFC 9000 3.1-3.3). */
static int h3qxw_cl_end_connect(int how) {
  if (how == 1) {
    return h3qxw_cl_reset(0, H3_REQUEST_CANCELLED, 0);
  }
  if (how == 2) {
    return h3qxw_cl_stop(0, H3_REQUEST_CANCELLED);
  }
  return qxsrvt_cl_stream_send(0, wired_span_of(0, 0), 1);
}

/* -17 6: the client ending the CONNECT stream (how) while its 200 waits
 * for credit closes the connection (H3_NO_ERROR), and the app hears of
 * no session, opened or closed. */
static void h3qxw_end_held(int how) {
  static qxtp tp;
  qxsrv*      q;
  tp                                    = qxsrv_moqt_tp(&qxsrvt_id);
  tp.initial_max_stream_data_bidi_local = 0;
  qxsrvt_cl_tp                          = &tp;
  q                                     = h3qxw_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_settings(1) && h3qxw_cl_connect("\"moqt-22\""));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 8);
  CHECK(q && h3qxw_cl_end_connect(how));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_cl_closed));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(qxsrvt_cl.code == 0x100);
  CHECK(h3qxw.sessions == 0 && h3qxw.closes == 0);
  h3qxw_end();
}

static void test_h3qx_wt_fin_while_200_held(void) { h3qxw_end_held(0); }

static void test_h3qx_wt_reset_while_200_held(void) { h3qxw_end_held(1); }

static void test_h3qx_wt_stop_while_200_held(void) { h3qxw_end_held(2); }

/* -17 6: on a live session the client resetting the CONNECT stream ends
 * it: the connection closes with H3_NO_ERROR and wt_on_session_close
 * fires once. */
static void test_h3qx_wt_connect_reset_ends_session(void) {
  qxsrv* q = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_reset(0, H3_REQUEST_CANCELLED, 0));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_cl_closed));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(qxsrvt_cl.code == 0x100);
  CHECK(h3qxw.sessions == 1 && h3qxw.closes == 1);
  h3qxw_end();
}

/* A unit server for an output the test sizes: qxconn + h3qx with
 * WebTransport on the fixture's run context, no sockets. Stream data
 * reaches h3qx through qxconn's on_stream, output to h3qxw_uo. */
static h3qx             h3qxw_uh;
static qxconn           h3qxw_us;
static wired_wt_session h3qxw_usess;
static u8               h3qxw_ub[QXREC_BUF];
static wired_obuf*      h3qxw_uo;

static void h3qxw_u_stream(void* ctx, u64 sid, wired_span d, int fin) {
  (void)ctx;
  h3qx_on_stream(&h3qxw_uh, &h3qxw_us, sid, d, fin, h3qxw_uo);
}
static void h3qxw_u_code(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}
static void h3qxw_u_dgram(void* ctx, wired_span d) { (void)ctx, (void)d; }
static void h3qxw_u_ready(void* ctx) { (void)ctx; }
static void h3qxw_u_close(void* ctx, int cause, u64 code, wired_span r) {
  (void)ctx, (void)cause, (void)code, (void)r;
}
static const qxconn_ev h3qxw_u_ev = {
    h3qxw_u_stream, h3qxw_u_code,  h3qxw_u_code,
    h3qxw_u_dgram,  h3qxw_u_ready, h3qxw_u_close,
};

/* One STREAM frame on sid (no FIN) in one record, output to out. */
static void h3qxw_u_rec(u64 sid, wired_span d, wired_obuf* out) {
  static u8    rec[1024];
  stream_frame f = {sid, 0, d.n, d.p, 0};
  h3qxw_uo       = out;
  qxconn_on_record(
      &h3qxw_us, wired_span_of(rec, frame_put_stream(rec, sizeof rec, &f)), out,
      1);
}

/* Both sides' parameters exchanged, h3qx started with WebTransport, the
 * client's SETTINGS (H3_DATAGRAM=1) on its control stream 2. */
static void h3qxw_unit(void) {
  static const u8 st[] = {0x00, 0x04, 0x02, 0x33, 0x01};
  qxtp            tp   = qxsrv_moqt_tp(&qxsrvt_id);
  wired_obuf      o    = obuf_of(h3qxw_ub, sizeof h3qxw_ub);
  u8              f[256];
  wired_obuf      fo = obuf_of(f, sizeof f);
  qxconn_init(&h3qxw_us, 1, &tp, &h3qxw_u_ev, 0, 0, 0);
  qxconn_start(&h3qxw_us, &o);
  qxtp_put_frame(&fo, &tp);
  qxconn_on_record(&h3qxw_us, wired_span_of(fo.p, fo.len), &o, 1);
  h3qx_init(&h3qxw_uh, 0, 0);
  h3qx_wt_enable(&h3qxw_uh, &qxsrvt_cfg, &h3qxw_usess);
  h3qx_start(&h3qxw_uh, &h3qxw_us, 1, &o);
  h3qxw_u_rec(2, wired_span_of(st, sizeof st), &o);
}

/* The 200 is written before wt_on_session runs: when it cannot be
 * written for a reason other than credit (an output with room for a
 * CONNECTION_CLOSE, 5 bytes, not for the 200) the connection closes with
 * H3_INTERNAL_ERROR and the app hears of no session, opened or closed. */
static void test_h3qx_wt_200_before_session_cb(void) {
  /* one record of Size 4: CONNECTION_CLOSE 0x1d, H3_INTERNAL_ERROR 0x102
   * as the varint 0x41 0x02, an empty reason (RFC 9000 19.19) */
  static const u8 cc[] = {0x04, 0x1d, 0x41, 0x02, 0x00};
  static u8       small[8];
  wired_obuf      o = obuf_of(small, sizeof small);
  qxsrv*          q = h3qxw_up();
  CHECK(q != 0);
  h3qxw_unit();
  CHECK(qxconn_state(&h3qxw_us) == QXCONN_ST_OPEN);
  h3qxw_u_rec(0, h3qxw_connect_req("webtransport", "\"moqt-22\"", 0), &o);
  CHECK(qxconn_state(&h3qxw_us) == QXCONN_ST_CLOSING);
  CHECK(
      bytes_span_eq(wired_span_of(small, o.len), wired_span_of(cc, sizeof cc)));
  CHECK(h3qxw.sessions == 0 && h3qxw.closes == 0);
  h3qxw_end();
}

/* -17 6: wired_server_wt_close_session sends WT_CLOSE_SESSION (0x2843)
 * with the app's code and message in a DATA frame plus FIN on the
 * CONNECT stream, then closes the connection with H3_NO_ERROR (0x100);
 * wt_on_session_close fires once. Bytes: DATA (0x00) of 10, capsule
 * type 0x2843 as a 2-byte varint (0x68 0x43), length 7, the 32-bit code
 * 0x0000002a, "bye". */
static void test_h3qx_wt_close_session_capsule(void) {
  static const u8 cap[] = {0x00, 0x0a, 0x68, 0x43, 0x07, 0x00,
                           0x00, 0x00, 0x2a, 'b',  'y',  'e'};
  qxsrv*          q     = h3qxw_session_up();
  usz             at    = 0;
  CHECK(q != 0);
  if (q) {
    at = h3qxw_cl.resp_n;
    CHECK(wired_server_wt_close_session(h3qxw.sess, 0x2a, h3qxw_s("bye")));
    /* already closing: 1, as qxsrv_close answers on raw QMux */
    CHECK(wired_server_wt_close_session(h3qxw.sess, 0x2a, h3qxw_s("bye")));
  }
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_cl_closed));
  CHECK(h3qxw_cl.resp_fin);
  CHECK(bytes_span_eq(
      wired_span_of(h3qxw_cl.resp + at, h3qxw_cl.resp_n - at),
      wired_span_of(cap, sizeof cap)));
  CHECK(qxsrvt_cl.code == 0x100);
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(h3qxw.closes == 1);
  h3qxw_end();
}

/* -17 6: the client ending the CONNECT stream ends the session:
 * wt_on_session_close fires exactly once. */
static void test_h3qx_wt_session_close_once(void) {
  qxsrv* q = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && qxsrvt_cl_stream_send(0, wired_span_of(0, 0), 1));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_cl_closed));
  qxsrvt_rounds(q, H3QXW_T0, TLSC_RX_CAP, 4);
  CHECK(h3qxw.closes == 1);
  h3qxw_end();
}

static int h3qxw_got_dgram_in(void) { return h3qxw.dgrams >= 1; }

/* RFC 9297 2.1: a client datagram behind quarter stream id 0 reaches
 * wt_on_datagram without it; one for another session id is dropped. */
static void test_h3qx_wt_datagram_in(void) {
  static const u8 other[] = {0x01, 'n', 'o'};
  static const u8 mine[]  = {0x00, 'h', 'i'};
  qxsrv*          q       = h3qxw_session_up();
  CHECK(q != 0);
  CHECK(q && h3qxw_cl_dgram(wired_span_of(other, sizeof other)));
  CHECK(q && h3qxw_cl_dgram(wired_span_of(mine, sizeof mine)));
  CHECK(q && qxsrvt_until(q, H3QXW_T0, TLSC_RX_CAP, h3qxw_got_dgram_in));
  CHECK(h3qxw.dgrams == 1);
  CHECK(bytes_span_eq(wired_span_of(h3qxw.dg, h3qxw.dg_n), h3qxw_s("hi")));
  h3qxw_end();
}

void test_h3qx_wt(void) {
  test_h3qx_wt_settings();
  test_h3qx_wt_connect_session_cb();
  test_h3qx_wt_client_without_dgram_rejected();
  test_h3qx_wt_uni_stream_signal_routed();
  test_h3qx_wt_reset_uses_rsa();
  test_h3qx_wt_datagram_fits_record();
  test_h3qx_wt_moq_setup();
  test_h3qx_wt_server_bidi_reply();
  test_h3qx_wt_server_stream_resets_reported();
  test_h3qx_wt_client_bidi_stop_then_reset();
  test_h3qx_wt_body_chunk_not_hijacked();
  test_h3qx_wt_rejected_request_chunk_not_claimed();
  test_h3qx_wt_client_tp_without_dgram_rejected();
  test_h3qx_wt_resource_check_status();
  test_h3qx_wt_origin_refused_403();
  test_h3qx_wt_second_connect_429();
  test_h3qx_wt_unknown_protocol_501();
  test_h3qx_wt_200_before_session_cb();
  test_h3qx_wt_200_waits_for_credit();
  test_h3qx_wt_fin_while_200_held();
  test_h3qx_wt_reset_while_200_held();
  test_h3qx_wt_stop_while_200_held();
  test_h3qx_wt_connect_reset_ends_session();
  test_h3qx_wt_close_session_capsule();
  test_h3qx_wt_session_close_once();
  test_h3qx_wt_datagram_in();
}
