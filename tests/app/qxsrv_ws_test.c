#include "app/http1/ws/wsfr.h"
#include "app/http1/ws/wshs.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/varint/varint.h"
#include "rfc8448_golden.h"
#include "tls/tlss_drive.h"

/* QMux over WebSocket on the TCP side (draft-lcurley-qmux-websocket-01):
 * a tlsc client offering http/1.1 sends the RFC 6455 upgrade, then QMux
 * records as masked binary messages with the Size dropped; the server's
 * messages and Close frames are read back. */

#define QXWST_T0 1000
/* RFC 6455 1.3 sample nonce (a test vector, not a secret). */
#define QXWST_KEY "dGhlIHNhbXBsZSBub25jZQ==" /* gitleaks:allow */
#define QXWST_PROTO "qmux-02.moqt-22"
/* Bytes the server streams in the multi-record test: three records. */
#define QXWST_BIG 40000

static const u8 qxwst_h11[]   = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
static const u8 qxwst_mkey[4] = {0xa1, 0xb2, 0xc3, 0xd4};

/* The client's WebSocket side and what the server callbacks saw. */
static struct {
  int no_tp;     /* never start the client QMux */
  int pad_first; /* a PADDING message before our transport parameters */
  u8  head[1024];
  usz head_n;
  int status; /* HTTP status of the response, 0 until it is complete */
  u8  ws[QXREC_MAX + 64];
  usz ws_n;
  int binaries;
  u8  first[8]; /* the first binary message's first bytes */
  usz first_n;
  int masked; /* server frames with the mask bit */
  int close_at;
  u16 close_code;
  int sessions;
  u8  alpn[16];
  usz alpn_n;
  u8  data[8];
  usz data_n;
  int origin_calls;
  int origin_ok;
  u8  origin[64];
  usz origin_n;
  u8  auth[32];
  usz auth_n;
  int wt_sessions; /* wt_on_session calls */
  u8  path[64];
  usz path_n;
  u8  proto[16];
  usz proto_n;
  wired_wt_session* sess;        /* the last raw session */
  int               after_close; /* frames read after the Close */
} qxwst;

static u8 qxwst_frame_b[QXREC_MAX + WSFR_HDR_MAX];
static u8 qxwst_big[QXWST_BIG];

/* One masked client frame (b0 = FIN|opcode), sealed and queued. */
static void qxwst_send_frame(u8 b0, wired_span p) {
  usz n              = 0;
  qxwst_frame_b[n++] = b0;
  if (p.n < 126) {
    qxwst_frame_b[n++] = (u8)(0x80 | p.n);
  } else {
    qxwst_frame_b[n++] = 0x80 | 126;
    be_put_be16(qxwst_frame_b + n, (u16)p.n);
    n += 2;
  }
  bytes_memcpy(qxwst_frame_b + n, qxwst_mkey, 4);
  n += 4;
  bytes_memcpy(qxwst_frame_b + n, p.p, p.n);
  wsfr_unmask(qxwst_frame_b + n, p.n, qxwst_mkey, 0);
  qxsrvt_cl_seal(wired_span_of(qxwst_frame_b, n + p.n));
}

/* Client QMux records, re-framed: one binary message per record. */
static void qxwst_pt(wired_span pt) {
  usz off = 0;
  while (off < pt.n) {
    u64 size = 0;
    usz k    = varint_decode(pt.p + off, pt.n - off, &size);
    if (k == 0) {
      break;
    }
    qxwst_send_frame(0x82, wired_span_of(pt.p + off + k, (usz)size));
    off += k + (usz)size;
  }
}

static void qxwst_start_qmux(void) {
  static const u8 pad[10] = {0};
  if (qxwst.pad_first) {
    qxwst_send_frame(0x82, wired_span_of(pad, sizeof pad));
  }
  qxsrvt_cl.no_tp = 0;
  qxsrvt_cl_start();
}

static int qxwst_head_done(void) {
  return qxwst.head_n >= 4 &&
         bytes_span_eq(
             wired_span_of(qxwst.head + qxwst.head_n - 4, 4),
             wired_span_of((const u8*)"\r\n\r\n", 4));
}

static void qxwst_status(void) {
  const u8* h  = qxwst.head;
  qxwst.status = (h[9] - '0') * 100 + (h[10] - '0') * 10 + (h[11] - '0');
  if (qxwst.status == 101 && !qxwst.no_tp) {
    qxwst_start_qmux();
  }
}

/* The response head, byte by byte; returns what follows it. */
static wired_span qxwst_head(wired_span a) {
  usz i = 0;
  while (i < a.n && !qxwst.status && qxwst.head_n < sizeof qxwst.head) {
    qxwst.head[qxwst.head_n++] = a.p[i++];
    if (qxwst_head_done()) {
      qxwst_status();
    }
  }
  return bytes_sub(a, i, a.n);
}

static void qxwst_binary(wired_span p) {
  if (qxwst.binaries++ == 0) {
    qxwst.first_n = (usz)u64_min(p.n, sizeof qxwst.first);
    bytes_memcpy(qxwst.first, p.p, qxwst.first_n);
  }
  if (p.n) {
    qxsrvt_cl_rec(0, p);
  }
}

static void qxwst_frame(const wsfr_hdr* h, const u8* p) {
  qxwst.masked += h->masked;
  qxwst.after_close += qxwst.close_at != 0;
  if (h->opcode == WSFR_OP_BINARY) {
    qxwst_binary(wired_span_of(p, (usz)h->len));
  }
  if (h->opcode == WSFR_OP_CLOSE) {
    qxwst.close_at   = ++qxsrvt_cl.seq;
    qxwst.close_code = h->len >= 2 ? be_get_be16(p) : 0;
  }
}

static int qxwst_whole(wsfr_hdr* h, usz off) {
  wired_span s = wired_span_of(qxwst.ws + off, qxwst.ws_n - off);
  return wsfr_parse(s, h, QXREC_MAX) == WSFR_OK && h->hdr + h->len <= s.n;
}

/* Server frames: every complete one is handled, the rest kept. */
static void qxwst_frames(void) {
  wsfr_hdr h;
  usz      off = 0;
  while (qxwst_whole(&h, off)) {
    qxwst_frame(&h, qxwst.ws + off + h.hdr);
    off += h.hdr + (usz)h.len;
  }
  bytes_move_down(qxwst.ws, qxwst.ws + off, qxwst.ws_n - off);
  qxwst.ws_n -= off;
}

static void qxwst_app(wired_span a) {
  if (!qxwst.status) {
    a = qxwst_head(a);
  }
  a.n = (usz)u64_min(a.n, sizeof qxwst.ws - qxwst.ws_n);
  bytes_memcpy(qxwst.ws + qxwst.ws_n, a.p, a.n);
  qxwst.ws_n += a.n;
  qxwst_frames();
}

static usz qxwst_cat(char* b, usz n, const char* s) {
  usz k = wired_cstr_len(s);
  bytes_memcpy(b + n, s, k);
  return n + k;
}

/* The upgrade request for path, with Origin when origin is not 0. */
static void qxwst_get(const char* path, const char* origin, const char* proto) {
  static char b[WSHS_HEAD_MAX + 1024];
  usz         n = qxwst_cat(b, 0, "GET ");
  n             = qxwst_cat(b, n, path);
  n             = qxwst_cat(
      b, n,
      " HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
  n = qxwst_cat(b, n, "Sec-WebSocket-Key: " QXWST_KEY "\r\n");
  n = qxwst_cat(b, n, "Sec-WebSocket-Protocol: ");
  n = qxwst_cat(b, n, proto);
  n = qxwst_cat(b, n, "\r\n");
  if (origin) {
    n = qxwst_cat(b, n, "Origin: ");
    n = qxwst_cat(b, n, origin);
    n = qxwst_cat(b, n, "\r\n");
  }
  n = qxwst_cat(b, n, "\r\n");
  qxsrvt_cl_seal(wired_span_of((const u8*)b, n));
}

static void qxwst_session(void* ctx, wired_wt_session* s, wired_span alpn) {
  (void)ctx;
  qxwst.sess = s;
  qxwst.sessions++;
  qxwst.alpn_n = (usz)u64_min(alpn.n, sizeof qxwst.alpn);
  bytes_memcpy(qxwst.alpn, alpn.p, qxwst.alpn_n);
}

static void qxwst_wt_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span proto) {
  (void)ctx, (void)s;
  qxwst.wt_sessions++;
  qxwst.path_n = (usz)u64_min(path.n, sizeof qxwst.path);
  bytes_memcpy(qxwst.path, path.p, qxwst.path_n);
  qxwst.proto_n = (usz)u64_min(proto.n, sizeof qxwst.proto);
  bytes_memcpy(qxwst.proto, proto.p, qxwst.proto_n);
}

static void qxwst_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  usz n = (usz)u64_min(d.n, sizeof qxwst.data - qxwst.data_n);
  (void)ctx, (void)s, (void)sid, (void)fin;
  bytes_memcpy(qxwst.data + qxwst.data_n, d.p, n);
  qxwst.data_n += n;
}

static int qxwst_origin(void* ctx, wired_span origin, wired_span auth) {
  (void)ctx;
  qxwst.origin_calls++;
  qxwst.origin_n = (usz)u64_min(origin.n, sizeof qxwst.origin);
  bytes_memcpy(qxwst.origin, origin.p, qxwst.origin_n);
  qxwst.auth_n = (usz)u64_min(auth.n, sizeof qxwst.auth);
  bytes_memcpy(qxwst.auth, auth.p, qxwst.auth_n);
  return qxwst.origin_ok;
}

/* A TCP side with WebSocket on /moq and the logging callbacks. */
static qxsrv* qxwst_up(void) {
  qxsrv* q;
  qxsrvt_ws_path = "/moq";
  q              = qxsrvt_start(0);
  qxsrvt_ws_path = 0;
  bytes_memset(&qxwst, 0, sizeof qxwst);
  if (!q) {
    return 0;
  }
  qxsrvt_cfg.wt_on_stream_data = qxwst_data;
  g_srvrun_env.raw_on_session  = qxwst_session;
  return q;
}

/* Every test ends here: the client closed, the TCP side stopped and the
 * session callback cleared. */
static void qxwst_end(void) {
  qxsrvt_end();
  g_srvrun_env.raw_on_session = 0;
}

static int qxwst_tls_open(void) { return qxsrvt_cl.tls.state == TLSC_OPEN; }
static int qxwst_has_status(void) { return qxwst.status != 0; }
static int qxwst_has_close(void) { return qxwst.close_at != 0; }

/* A fresh client offering http/1.1, its QMux started only after a 101. */
static int qxwst_new(qxsrv* q, u64 now) {
  qxsrvt_q = q;
  bytes_memset(&qxsrvt_cl, 0, sizeof qxsrvt_cl);
  qxsrvt_cl.ob       = obuf_of(qxsrvt_cl.out, sizeof qxsrvt_cl.out);
  qxsrvt_cl.no_tp    = 1;
  qxsrvt_cl.now      = now;
  qxsrvt_cl.app_hook = qxwst_app;
  qxsrvt_cl.pt_hook  = qxwst_pt;
  qxsrvt_cl.fd       = qxsrvt_connect();
  tlss_fixture_trust(
      wired_span_of(realchain_root_der, sizeof realchain_root_der));
  qxconn_init(&qxsrvt_cl.qx, 0, &q->local, &qxsrvt_cl_ev, 0, now, 0);
  return qxsrvt_cl.fd >= 0 &&
         tlsc_start(
             &qxsrvt_cl.tls,
             &(tlsc_cfg){
                 &tlss_fixture_cs, wired_span_of((const u8*)"example.com", 11),
                 QXSRVT_NOW, wired_span_of(qxwst_h11, sizeof qxwst_h11)},
             &qxsrvt_cl.ob) &&
         qxsrvt_until(q, now, TLSC_RX_CAP, qxwst_tls_open);
}

/* TLS, then the upgrade request; 1 once the response head is read. */
static int qxwst_ask(
    qxsrv* q, const char* path, const char* origin, const char* proto) {
  if (!qxwst_new(q, QXWST_T0)) {
    return 0;
  }
  qxwst_get(path, origin, proto);
  return qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_has_status);
}

/* Upgraded, and both QMux ends saw the other's transport parameters. */
static int qxwst_open(qxsrv* q) {
  return qxwst_ask(q, "/moq", 0, QXWST_PROTO) && qxwst.status == 101 &&
         qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxsrvt_both_ready);
}

static int qxwst_big_done(void) {
  return qxsrvt_cl.fins == 1 && qxsrvt_cl.got_n == QXWST_BIG;
}

static int qxwst_data_in(void) { return qxwst.data_n == 3; }

static void test_qxsrv_ws_upgrade_and_qmux(void) {
  static const u8 tp[8] = {0xff, 0x51, 0x53, 0x30, 0x0d, 0x0a, 0x0d, 0x0a};
  qxsrv*          q     = qxwst_up();
  qxsrv_conn*     c;
  i64             sid;
  CHECK(q != 0);
  qxsrvt_cfg.wt_origin_check = qxwst_origin;
  qxwst.origin_ok            = 1;
  CHECK(qxwst_ask(q, "/moq?room=1", "https://example.com", QXWST_PROTO));
  CHECK(qxwst.status == 101 && qxwst.origin_calls == 1);
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxsrvt_both_ready));
  CHECK(qxwst.first_n == 8);
  CHECK(bytes_span_eq(wired_span_of(qxwst.first, 8), wired_span_of(tp, 8)));
  CHECK(qxwst.masked == 0);
  /* no wt_on_session registered: told as raw QUIC */
  CHECK(qxwst.sessions == 1 && qxwst.wt_sessions == 0);
  CHECK(bytes_span_eq(
      wired_span_of(qxwst.alpn, qxwst.alpn_n),
      wired_span_of((const u8*)"moqt-22", 7)));
  /* client stream data reaches the session callback */
  sid = qxconn_open(&qxsrvt_cl.qx, 0);
  CHECK(sid >= 0);
  CHECK(qxsrvt_cl_stream_send((u64)sid, wired_span_of((const u8*)"abc", 3), 1));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_data_in));
  /* a server send over several records arrives whole */
  for (usz i = 0; i < QXWST_BIG; i++) {
    qxwst_big[i] = (u8)(i * 7);
  }
  c = qxsrvt_slot(q);
  CHECK(c && c->ws);
  CHECK(
      c &&
      qxsrv_wt_open(&c->sess, 0, wired_span_of(qxwst_big, QXWST_BIG), 1) >= 0);
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_big_done));
  CHECK(bytes_span_eq(
      wired_span_of(qxsrvt_cl.got, QXWST_BIG),
      wired_span_of(qxwst_big, QXWST_BIG)));
  CHECK(qxwst.binaries >= 4);
  qxwst_end();
}

/* RFC 7301 3.2: with WebSocket on, http/1.1 is in the TCP ALPN set and a
 * ClientHello without ALPN (RFC 8448 3) is taken as http/1.1. */
static void test_qxsrv_ws_no_alpn_ok(void) {
  qxsrv*     q = qxwst_up();
  wired_span list;
  CHECK(q != 0);
  list = wired_span_of((const u8*)q->tls.alpns, wired_cstr_len(q->tls.alpns));
  CHECK(
      bytes_span_eq(list, wired_span_of((const u8*)"moqt-22qx http/1.1", 18)));
  CHECK(q->tls.alpn_absent != 0);
  tlsst_srv(q->tls.alpns, q->tls.alpn_absent);
  tlsst_plain(22, 1, wired_span_of(r8448_ch, sizeof r8448_ch));
  CHECK(tlss_fixture_to_srv(&tlsst_l) == TLSS_HANDSHAKE);
  CHECK(bytes_span_eq(
      tlss_alpn(&tlsst_s), wired_span_of((const u8*)"http/1.1", 8)));
  qxwst_end();
  /* without WebSocket nothing changes */
  q = qxsrvt_start(0);
  CHECK(q && q->tls.alpn_absent == 0);
  CHECK(bytes_span_eq(
      wired_span_of((const u8*)q->tls.alpns, wired_cstr_len(q->tls.alpns)),
      wired_span_of((const u8*)"moqt-22qx", 9)));
  qxwst_end();
}

/* draft-ietf-quic-qmux-02 4.2 over WebSocket: PADDING may precede the
 * client's transport parameters. */
static void test_qxsrv_ws_padding_before_tp_ok(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  qxwst.pad_first = 1;
  CHECK(qxwst_open(q));
  CHECK(qxwst.sessions == 1 && qxsrvt_cl.closed_at == 0);
  qxwst_end();
}

static void test_qxsrv_ws_origin_403(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  qxsrvt_cfg.wt_origin_check = qxwst_origin;
  CHECK(qxwst_ask(q, "/moq", "HTTPS://Example.COM:443", QXWST_PROTO));
  CHECK(qxwst.status == 403 && qxwst.origin_calls == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxwst.origin, qxwst.origin_n),
      wired_span_of((const u8*)"https://example.com", 19)));
  CHECK(bytes_span_eq(
      wired_span_of(qxwst.auth, qxwst.auth_n),
      wired_span_of((const u8*)"example.com", 11)));
  CHECK(qxwst.sessions == 0);
  qxwst_end();
  /* an Origin that does not normalize ("null") is refused too */
  q                          = qxwst_up();
  qxsrvt_cfg.wt_origin_check = qxwst_origin;
  qxwst.origin_ok            = 1;
  CHECK(qxwst_ask(q, "/moq", "null", QXWST_PROTO));
  CHECK(qxwst.status == 403 && qxwst.origin_calls == 0);
  qxwst_end();
}

static void test_qxsrv_ws_wrong_path_404(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_ask(q, "/moqx", 0, QXWST_PROTO));
  CHECK(qxwst.status == 404 && qxwst.sessions == 0);
  CHECK(qxsrvt_eof(qxsrvt_cl.fd));
  qxwst_end();
}

/* draft-lcurley-qmux-websocket-01 3.1: no supported token, no upgrade. */
static void test_qxsrv_ws_no_protocol_400(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_ask(q, "/moq", 0, "qmux-02.moqt-19"));
  CHECK(qxwst.status == 400 && qxwst.sessions == 0);
  qxwst_end();
}

/* With wt_on_session registered, a WebSocket session is told like a
 * WebTransport one: path is the GET request-target with its query, and
 * protocol the native ALPN the subprotocol picked. */
static void test_qxsrv_ws_wt_session_path(void) {
  static const char target[] = "/moq?room=AAAAAAAAAAAAAAAAAAAAAA&host=ab";
  qxsrv*            q        = qxwst_up();
  CHECK(q != 0);
  qxsrvt_cfg.wt_on_session = qxwst_wt_session;
  CHECK(qxwst_ask(q, target, 0, QXWST_PROTO) && qxwst.status == 101);
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxsrvt_both_ready));
  CHECK(qxwst.wt_sessions == 1 && qxwst.sessions == 0);
  CHECK(bytes_span_eq(
      wired_span_of(qxwst.path, qxwst.path_n),
      wired_span_of((const u8*)target, sizeof target - 1)));
  CHECK(bytes_span_eq(
      wired_span_of(qxwst.proto, qxwst.proto_n),
      wired_span_of((const u8*)"moqt-22", 7)));
  qxwst_end();
}

/* The target is kept in the slot's head buffer, so its bound is
 * WSHS_HEAD_MAX: a longer one fills the head and is refused 431. */
static void test_qxsrv_ws_long_target_431(void) {
  static char path[WSHS_HEAD_MAX + 8];
  qxsrv*      q = qxwst_up();
  CHECK(q != 0);
  bytes_memcpy(path, "/moq?q=", 7);
  bytes_memset(path + 7, 'a', WSHS_HEAD_MAX);
  path[sizeof path - 1]    = 0;
  qxsrvt_cfg.wt_on_session = qxwst_wt_session;
  CHECK(qxwst_ask(q, path, 0, QXWST_PROTO));
  CHECK(qxwst.status == 431 && qxwst.wt_sessions == 0);
  qxwst_end();
}

static void test_qxsrv_ws_head_timeout_408(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_new(q, QXWST_T0));
  qxsrvt_rounds(q, QXWST_T0 + WSHS_HEAD_TIMEOUT_MS - 1, TLSC_RX_CAP, 3);
  CHECK(qxwst.status == 0);
  CHECK(qxsrvt_until(
      q, QXWST_T0 + WSHS_HEAD_TIMEOUT_MS, TLSC_RX_CAP, qxwst_has_status));
  CHECK(qxwst.status == 408);
  qxwst_end();
}

static int qxwst_gone(void) {
  return qxsrvt_cl.eof && qxsrvt_count(qxsrvt_q, QXSRV_FREE) == QXSRV_MAX_CONNS;
}

/* No transport parameters within the first-frame timeout: CONNECTION_CLOSE
 * PROTOCOL_VIOLATION in a final message, then Close 1008. */
static void test_qxsrv_ws_tp_timeout_1008(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  qxwst.no_tp = 1;
  CHECK(qxwst_ask(q, "/moq", 0, QXWST_PROTO));
  CHECK(qxwst.status == 101);
  CHECK(qxsrvt_until(
      q, QXWST_T0 + QXSRV_TP_TIMEOUT_MS, TLSC_RX_CAP, qxwst_has_close));
  CHECK(qxwst.close_code == 1008);
  CHECK(qxsrvt_cl.closed_at && qxsrvt_cl.closed_at < qxwst.close_at);
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  /* the peer never answers: the drain ends at its timer */
  CHECK(qxsrvt_until(
      q, QXWST_T0 + QXSRV_TP_TIMEOUT_MS + QXSRV_DRAIN_MS, TLSC_RX_CAP,
      qxwst_gone));
  qxwst_end();
}

static int qxwst_draining(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_DRAIN) == 1;
}

static int qxwst_all_free(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_FREE) == QXSRV_MAX_CONNS;
}

/* draft-lcurley-qmux-websocket-01 6 and RFC 6455 7.1.1: CONNECTION_CLOSE,
 * then Close; the peer keeps sending (and has not read our close_notify,
 * so does not answer it), and the drain reads and drops that input until
 * the peer's Close frees the slot. Nothing unread is left, so no reset
 * discards what we sent: the peer still reads both, then EOF. */
static void test_qxsrv_ws_close_drains(void) {
  static const u8 pad[4] = {0};
  static const u8 bye[2] = {0x03, 0xe8};
  qxsrv*          q      = qxwst_up();
  qxsrv_conn*     c;
  CHECK(q != 0);
  CHECK(qxwst_open(q));
  c = qxsrvt_slot(q);
  CHECK(c && qxsrv_close(c, 7, wired_span_of((const u8*)"bye", 3)) == 1);
  qxwst_send_frame(0x82, wired_span_of(pad, sizeof pad));
  qxsrvt_rounds(q, QXWST_T0, 0, 4);
  CHECK(qxwst_draining());
  qxwst_send_frame(0x82, wired_span_of(pad, sizeof pad));
  qxwst_send_frame(0x89, wired_span_of(pad, sizeof pad));
  qxsrvt_rounds(q, QXWST_T0, 0, 4);
  CHECK(qxwst_draining());
  qxwst_send_frame(0x88, wired_span_of(bye, sizeof bye));
  CHECK(qxsrvt_until(q, QXWST_T0, 0, qxwst_all_free));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_gone));
  CHECK(qxsrvt_cl.code == 7 && qxsrvt_cl.closed_at < qxwst.close_at);
  CHECK(qxwst.close_code == 1000 && qxwst.close_at < qxsrvt_cl.eof_at);
  qxwst_end();
}

/* setsockopt(2) SO_SNDBUF (Linux uapi asm-generic/socket.h). */
#define QXWST_SO_SNDBUF 7
#define QXWST_IDLE_MS 10000

/* Seal junk into c's ring each round until the Close frame cannot fit:
 * the peer never reads and the socket takes nothing more. */
static void qxwst_fill_ring(qxsrv* q, qxsrv_conn* c) {
  static u8 junk[TLSREC_PLAIN_MAX];
  for (int i = 0; i < 4000 && qxsrv_op_room(c) >= 8; i++) {
    wired_obuf o = obuf_of(junk, sizeof junk);
    o.len        = (usz)u64_min(sizeof junk, qxsrv_op_room(c));
    qxsrv_seal(c, &o);
    qxsrvt_rounds(q, QXWST_T0, 0, 1);
  }
}

/* A peer that stops reading and sending: the idle close cannot write the
 * Close frame, yet the slot drains under the drain timer (a deadline in
 * the future, so the poll loop sleeps) and is freed when it fires. */
static void test_qxsrv_ws_unread_close_bounded(void) {
  qxsrv*      q = qxwst_up();
  qxsrv_conn* c;
  u64         t = QXWST_T0 + QXWST_IDLE_MS + 1;
  u64         d;
  int         v = 4096;
  CHECK(q != 0);
  q->local.max_idle_timeout_ms = QXWST_IDLE_MS;
  CHECK(qxwst_open(q));
  c = qxsrvt_slot(q);
  CHECK(c != 0);
  if (!c) {
    qxwst_end();
    return;
  }
  wired_arch_setsockopt(c->fd, WIRED_SOL_SOCKET, QXWST_SO_SNDBUF, &v, sizeof v);
  qxwst_fill_ring(q, c);
  qxsrvt_rounds(q, QXWST_T0, 0, 3);
  CHECK(qxsrv_op_room(c) < 8);
  qxsrvt_rounds(q, t, 0, 2);
  CHECK(c->phase == QXSRV_DRAIN && c->wsc.closed == 0);
  d = qxsrv_next_deadline_ms(q);
  CHECK(d > t && d <= t + QXSRV_DRAIN_MS);
  qxsrvt_rounds(q, d - 1, 0, 2);
  CHECK(c->phase == QXSRV_DRAIN);
  qxsrvt_rounds(q, d, 0, 2);
  CHECK(qxwst_all_free());
  qxwst_end();
}

static void test_qxsrv_ws_shutdown_close_1001(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_open(q));
  qxsrv_shutdown(q, QXWST_T0);
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_has_close));
  CHECK(qxwst.close_code == 1001);
  CHECK(qxsrvt_cl.closed_at && qxsrvt_cl.code == 0);
  CHECK(qxsrvt_cl.closed_at < qxwst.close_at);
  qxwst_end();
}

static int qxwst_closes;

static void qxwst_sess_close(void* ctx, wired_wt_session* s) {
  (void)ctx, (void)s;
  qxwst_closes++;
}

/* RFC 6455 5.5.1 and draft-lcurley-qmux-websocket-01 6: the peer's Close
 * is echoed and ends the session; the slot is freed. */
static void test_qxsrv_ws_peer_close(void) {
  static const u8 bye[2] = {0x03, 0xe8};
  qxsrv*          q      = qxwst_up();
  CHECK(q != 0);
  qxwst_closes                   = 0;
  qxsrvt_cfg.wt_on_session_close = qxwst_sess_close;
  CHECK(qxwst_open(q));
  qxwst_send_frame(0x88, wired_span_of(bye, sizeof bye));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_gone));
  CHECK(qxwst.close_code == 1000 && qxwst_closes == 1);
  qxwst_end();
}

static i64 qxwst_late_sid;
static int qxwst_late_rc; /* stream_send's result inside the close event */

static void qxwst_late_send(void* ctx, wired_wt_session* s) {
  (void)ctx;
  qxwst_late_rc = wired_server_wt_stream_send(
      s, (u64)qxwst_late_sid, wired_span_of((const u8*)"y", 1), 0);
}

/* RFC 6455 5.5.1: after the peer's Close no data frame follows our Close;
 * the app's send during and after the session's end is refused. */
static void test_qxsrv_ws_no_data_after_close(void) {
  static const u8 bye[2] = {0x03, 0xe8};
  qxsrv*          q      = qxwst_up();
  CHECK(q != 0);
  qxwst_late_rc                  = 0;
  qxsrvt_cfg.wt_on_session_close = qxwst_late_send;
  CHECK(qxwst_open(q) && qxwst.sess != 0);
  qxwst_late_sid =
      wired_server_wt_open_uni_stream(qxwst.sess, wired_span_of(bye, 1));
  CHECK(qxwst_late_sid >= 0);
  qxwst_send_frame(0x88, wired_span_of(bye, sizeof bye));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_gone));
  CHECK(qxwst.close_code == 1000 && qxwst_late_rc < 0);
  CHECK(
      wired_server_wt_stream_send(
          qxwst.sess, (u64)qxwst_late_sid, wired_span_of(bye, 1), 0) < 0);
  /* backstop: cannot fail on its own while the API gate above refuses */
  CHECK(qxwst.after_close == 0);
  qxsrvt_cfg.wt_on_session_close = 0;
  qxwst_end();
}

/* draft-lcurley-qmux-websocket-01 4.1: a text message is a connection
 * error: CONNECTION_CLOSE 0x0a, then Close 1003. */
static void test_qxsrv_ws_text_closes_1003(void) {
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_open(q));
  qxwst_send_frame(0x81, wired_span_of((const u8*)"hi", 2));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_has_close));
  CHECK(qxwst.close_code == 1003);
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  CHECK(qxsrvt_cl.closed_at && qxsrvt_cl.closed_at < qxwst.close_at);
  qxwst_end();
}

/* RFC 6455 7.4.1: a QMux protocol error other than the first-frame
 * timeout or the ping limit closes with 1002. */
static void test_qxsrv_ws_qmux_error_1002(void) {
  static const u8 bad[1] = {0x1f}; /* no such frame type */
  qxsrv*          q      = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_open(q));
  qxwst_send_frame(0x82, wired_span_of(bad, sizeof bad));
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_has_close));
  CHECK(qxsrvt_cl.code != 0 && qxsrvt_cl.closed_at < qxwst.close_at);
  CHECK(qxwst.close_code == 1002);
  qxwst_end();
}

/* draft-lcurley-qmux-websocket-01 7: QX_PING requests past the limit are
 * a policy violation, Close 1008. */
static void test_qxsrv_ws_ping_limit_1008(void) {
  u8     b[16]; /* an 8-byte type and the sequence number */
  qxsrv* q = qxwst_up();
  CHECK(q != 0);
  CHECK(qxwst_open(q));
  for (u64 i = 0; i <= QXMON_PING_PER_10S; i++) {
    wired_obuf o = obuf_of(b, sizeof b);
    qxping_put(&o, 0, i);
    qxwst_send_frame(0x82, wired_span_of(b, o.len));
    qxsrvt_rounds(q, QXWST_T0, TLSC_RX_CAP, 1);
  }
  CHECK(qxsrvt_until(q, QXWST_T0, TLSC_RX_CAP, qxwst_has_close));
  CHECK(qxsrvt_cl.code == ERR_PROTOCOL_VIOLATION);
  CHECK(qxwst.close_code == 1008);
  qxwst_end();
}

void test_qxsrv_ws(void) {
  test_qxsrv_ws_upgrade_and_qmux();
  test_qxsrv_ws_no_alpn_ok();
  test_qxsrv_ws_padding_before_tp_ok();
  test_qxsrv_ws_origin_403();
  test_qxsrv_ws_wrong_path_404();
  test_qxsrv_ws_no_protocol_400();
  test_qxsrv_ws_wt_session_path();
  test_qxsrv_ws_long_target_431();
  test_qxsrv_ws_head_timeout_408();
  test_qxsrv_ws_tp_timeout_1008();
  test_qxsrv_ws_close_drains();
  test_qxsrv_ws_unread_close_bounded();
  test_qxsrv_ws_shutdown_close_1001();
  test_qxsrv_ws_text_closes_1003();
  test_qxsrv_ws_peer_close();
  test_qxsrv_ws_no_data_after_close();
  test_qxsrv_ws_qmux_error_1002();
  test_qxsrv_ws_ping_limit_1008();
}
