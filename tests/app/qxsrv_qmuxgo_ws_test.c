#include "app/http1/ws/wshs.h"
#include "app/qxsrv_replay.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "qmuxgo_ws_golden.h"
#include "qmuxgo_ws_noalpn_golden.h"

/* qxsrv pinned to qmux-go over WebSocket (draft-lcurley-qmux-websocket-01
 * over RFC 6455 over RFC 9846 TLS): the client bytes of
 * qmuxgo_ws_golden.h go into a qxsrv slot whose tlss is reseeded with the
 * capture's seed, and everything the server writes must equal what it
 * wrote to qmux-go, byte for byte. The events below are the capture's
 * server application too (tasks/qmux-peer/seeded includes this file), so
 * both runs make the same calls. */

/* The server clock in the capture and here: no timer fires. */
#define QMUXWS_T0 1000
/* What the events keep of received stream data and datagrams. */
#define QMUXWS_GOT_MAX 64
/* The CONNECTION_CLOSE (0x1d) code the server sends on "close-me". */
#define QMUXWS_SRV_CODE 0x15

static const char qmuxws_close_me[]   = "close-me";
static const char qmuxws_srv_reason[] = "bye-from-wired";

/* What the server's events saw in one run. ctx is the slot. */
static struct {
  int  ready;
  int  ws;   /* slot runs QMux over WebSocket */
  qxtp peer; /* the client's transport parameters */
  u8   target[16];
  usz  target_n; /* the GET request-target */
  u8   native[16];
  usz  native_n; /* the ALPN the subprotocol picked */
  int  uni_open;
  u64  uni_to;
  int  send_fail;
  u8   got[QMUXWS_GOT_MAX];
  usz  got_n;
  u8   dg[QMUXWS_GOT_MAX];
  usz  dg_n;
  int  dg_ok;
  u64  pings; /* QX_PING requests seen, at on_close */
  int  closes;
  int  cause;
  u64  code;
} qmuxws_log;

static void qmuxws_keep(u8* buf, usz* n, usz max, wired_span d) {
  if (*n + d.n <= max) {
    bytes_memcpy(buf + *n, d.p, d.n);
    *n += d.n;
  }
}

static void qmuxws_send(qxsrv_conn* c, u64 sid, wired_span d, int fin) {
  qmuxws_log.send_fail += !qxsrv_send(c, sid, d, fin);
}

/* A client uni stream is echoed on one server uni stream. */
static void qmuxws_uni(qxsrv_conn* c, wired_span d, int fin) {
  if (!qmuxws_log.uni_open) {
    qmuxws_log.uni_to   = (u64)qxconn_open(&c->qx, 0);
    qmuxws_log.uni_open = 1;
  }
  qmuxws_send(c, qmuxws_log.uni_to, d, fin);
}

static int qmuxws_is_close(wired_span d) {
  return bytes_span_eq(
      d, wired_span_of((const u8*)qmuxws_close_me, sizeof qmuxws_close_me - 1));
}

/* Bidi data is echoed on its stream, uni data on a server uni stream;
 * "close-me" closes the connection (draft-lcurley-qmux-websocket-01 6). */
static void qmuxws_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn* c = ctx;
  qmuxws_keep(qmuxws_log.got, &qmuxws_log.got_n, QMUXWS_GOT_MAX, d);
  if (qmuxws_is_close(d)) {
    qxsrv_close(
        c, QMUXWS_SRV_CODE,
        wired_span_of(
            (const u8*)qmuxws_srv_reason, sizeof qmuxws_srv_reason - 1));
    return;
  }
  if (sid & 2) {
    qmuxws_uni(c, d, fin);
    return;
  }
  qmuxws_send(c, sid, d, fin);
}

static void qmuxws_code(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}

/* A datagram is echoed. */
static void qmuxws_dgram(void* ctx, wired_span d) {
  qxsrv_conn* c = ctx;
  qmuxws_keep(qmuxws_log.dg, &qmuxws_log.dg_n, QMUXWS_GOT_MAX, d);
  qmuxws_log.dg_ok += qxsrv_wt_dgram(&c->sess, d);
}

static void qmuxws_ready(void* ctx) {
  qxsrv_conn* c   = ctx;
  wired_span  nat = qxsrv_native(c);
  qmuxws_log.ready++;
  qmuxws_log.ws       = c->ws;
  qmuxws_log.peer     = c->qx.peer;
  qmuxws_log.target_n = (usz)u64_min(c->ws_target.n, sizeof qmuxws_log.target);
  bytes_memcpy(qmuxws_log.target, c->ws_target.p, qmuxws_log.target_n);
  qmuxws_log.native_n = (usz)u64_min(nat.n, sizeof qmuxws_log.native);
  bytes_memcpy(qmuxws_log.native, nat.p, qmuxws_log.native_n);
}

static void qmuxws_closed(void* ctx, int cause, u64 code, wired_span r) {
  qxsrv_conn* c = ctx;
  (void)r;
  qmuxws_log.closes++;
  qmuxws_log.cause = cause;
  qmuxws_log.code  = code;
  qmuxws_log.pings = c->qx.ping_rx_next;
}

static const qxconn_ev qmuxws_ev = {
    qmuxws_stream, qmuxws_code,  qmuxws_code,
    qmuxws_dgram,  qmuxws_ready, qmuxws_closed,
};

/* A started TCP side serving WebSocket on /moq with the events above. */
static qxsrv* qmuxws_up(void) {
  qxsrv* q;
  qxsrvt_ws_path = "/moq";
  q              = qxsrvt_start(0);
  qxsrvt_ws_path = 0;
  bytes_memset(&qmuxws_log, 0, sizeof qmuxws_log);
  if (q) {
    qxsrv_set_conn_ev(q, &qmuxws_ev);
  }
  qxsrvt_q = q;
  return q;
}

/* ---- Replay: the client bytes in, the server bytes out. ---- */

static void qmuxws_step(qxsrv* q) { qxsrv_step(q, &qxsrvt_cfg, QMUXWS_T0); }

static const qxsrvr_cfg qmuxws_replay_cfg = {
    qmuxws_seed, QMUXWS_T0, qmuxws_step};

/* Replay one captured connection; 1 when the server ended it and wrote
 * exactly s2c. The capture's client kept the connection open until it
 * read the server's close (so the drain of draft-lcurley-qmux-websocket-01
 * 6 saw EOF only after the Close frame went out). */
static int qmuxws_replay(const u8* c2s, usz c2s_n, const u8* s2c, usz s2c_n) {
  int ok = qxsrvr_run(
      &qmuxws_replay_cfg, qmuxws_up(), wired_span_of(c2s, c2s_n),
      wired_span_of(s2c, s2c_n), s2c_n);
  qxsrvt_stop();
  return ok;
}

/* Connection A: upgrade, TP, uni, bidi, datagram, WebSocket Ping/Pong,
 * QX_PING, then qmux-go's CONNECTION_CLOSE (0x1d). */
static int qmuxws_run_a(void) {
  return qmuxws_replay(
      qmuxws_a_c2s, sizeof qmuxws_a_c2s, qmuxws_a_s2c, sizeof qmuxws_a_s2c);
}

/* Connection B: upgrade, TP, then "close-me" and the server's close. */
static int qmuxws_run_b(void) {
  return qmuxws_replay(
      qmuxws_b_c2s, sizeof qmuxws_b_c2s, qmuxws_b_s2c, sizeof qmuxws_b_s2c);
}

static wired_span qmuxws_pt_a(void) {
  return wired_span_of(qmuxws_a_pt_s2c, sizeof qmuxws_a_pt_s2c);
}

static int qmuxws_pt_has(wired_span pt, const u8* p, usz n) {
  return qxsrvr_find(pt, wired_span_of(p, n)) >= 0;
}

/* The decrypted bytes right after the 101 head (the first message). */
static wired_span qmuxws_after_head(wired_span pt) {
  i64 i = qxsrvr_find(pt, wired_span_of((const u8*)"\r\n\r\n", 4));
  if (i < 0) {
    return wired_span_of(pt.p, 0); /* no head: an empty view, compares fail */
  }
  return wired_span_of(pt.p + i + 4, pt.n - (usz)i - 4);
}

/* RFC 6455 4.2.2: the captured 101 is byte-equal inside the compared
 * output, names the qmux-02.moqt-22 subprotocol, and its Accept value is
 * wshs_accept_key of the key qmux-go sent; the slot served /moq with the
 * native ALPN moqt-22 (draft-lcurley-qmux-websocket-01 3.1). */
static void test_qmuxgo_ws_upgrade_replay(void) {
  u8         acc[28];
  wired_span pt = qmuxws_pt_a();
  CHECK(qmuxws_run_a());
  CHECK(qmuxws_log.ready == 1);
  CHECK(qmuxws_log.ws == 1);
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.target, qmuxws_log.target_n), "/moq"));
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.native, qmuxws_log.native_n), "moqt-22"));
  CHECK(qmuxws_pt_has(pt, (const u8*)"HTTP/1.1 101 ", 13));
  CHECK(qmuxws_pt_has(
      pt, (const u8*)"Sec-WebSocket-Protocol: qmux-02.moqt-22\r\n", 41));
  CHECK(wshs_accept_key(
      wired_span_of((const u8*)qmuxws_a_ws_key, sizeof qmuxws_a_ws_key - 1),
      acc));
  CHECK(qmuxws_pt_has(pt, (const u8*)"Sec-WebSocket-Accept: ", 22));
  CHECK(qmuxws_pt_has(pt, acc, sizeof acc));
}

/* draft-lcurley-qmux-websocket-01 4: the server's first binary message
 * carries QX_TRANSPORT_PARAMETERS with its Size dropped, and qmux-go's
 * own are parsed (its DefaultConfig plus the capture's EnableDatagrams). */
static void test_qmuxgo_ws_tp_message_replay(void) {
  /* FIN|binary, 7-bit length 64 (the 64-byte TP frame of the TCP capture,
   * its Size dropped), then the frame type ff 51 53 30 0d 0a 0d 0a
   * (draft-ietf-quic-qmux-02 4.2) directly. */
  static const u8 tp_head[] = {0x82, 0x40, 0xff, 0x51, 0x53,
                               0x30, 0x0d, 0x0a, 0x0d, 0x0a};
  wired_span      first     = qmuxws_after_head(qmuxws_pt_a());
  const qxtp*     p         = &qmuxws_log.peer;
  CHECK(qmuxws_run_a());
  CHECK(first.n >= sizeof tp_head);
  CHECK(bytes_span_eq(
      wired_span_of(first.p, sizeof tp_head),
      wired_span_of(tp_head, sizeof tp_head)));
  CHECK(p->max_idle_timeout_ms == 30000);
  CHECK(p->initial_max_data == 1048576);
  CHECK(p->initial_max_stream_data_bidi_local == 524288);
  CHECK(p->initial_max_stream_data_bidi_remote == 524288);
  CHECK(p->initial_max_stream_data_uni == 524288);
  CHECK(p->initial_max_streams_bidi == 100);
  CHECK(p->initial_max_streams_uni == 100);
  CHECK(p->max_record_size == 16382);
  CHECK(p->max_datagram_frame_size == 1200);
  CHECK(!p->reset_stream_at);
}

/* draft-lcurley-qmux-websocket-01 4: one record per binary message, uni
 * and bidi STREAM data in order, each echoed. */
static void test_qmuxgo_ws_stream_replay(void) {
  CHECK(qmuxws_run_a());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.got, qmuxws_log.got_n), "uni-hellobidi-hello"));
  CHECK(qmuxws_log.uni_to == 3);
  CHECK(qmuxws_log.send_fail == 0);
}

/* RFC 9221 via draft-ietf-quic-qmux-02 5: one DATAGRAM each way. */
static void test_qmuxgo_ws_datagram_replay(void) {
  CHECK(qmuxws_run_a());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.dg, qmuxws_log.dg_n), "dgram-hello"));
  CHECK(qmuxws_log.dg_ok == 1);
}

/* RFC 6455 5.5.2/5.5.3: gorilla's Ping gets a Pong with the same payload;
 * draft-ietf-quic-qmux-02 6.2: the keep-alive QX_PINGs are answered (the
 * answers are in the compared server bytes). */
static void test_qmuxgo_ws_ping_replay(void) {
  static const u8 pong[] = {0x80 | WSFR_OP_PONG,
                            10,
                            'h',
                            'e',
                            'l',
                            'l',
                            'o',
                            '-',
                            'p',
                            'i',
                            'n',
                            'g'};
  CHECK(qmuxws_run_a());
  CHECK(qmuxws_log.pings == 3);
  CHECK(qmuxws_pt_has(qmuxws_pt_a(), pong, sizeof pong));
}

/* The ciphertext length of the n-th TLS record from the end of s, or 0
 * when the records do not tile s exactly. */
static usz qmuxws_rec_from_end(wired_span s, usz n) {
  usz off      = 0;
  usz last2[2] = {0, 0};
  while (off + TLSREC_HDR <= s.n) {
    last2[1] = last2[0];
    last2[0] = be_get_be16(s.p + off + 3);
    off += TLSREC_HDR + last2[0];
  }
  return off == s.n ? last2[n] : 0;
}

/* draft-lcurley-qmux-websocket-01 6: qmux-go's CONNECTION_CLOSE (0x1d)
 * ends connection A; on B the server sends its own 0x1d message, then
 * Close 1000 and close_notify. qmux-go closed as soon as it read the 0x1d,
 * so the Close and the close_notify are not in the client-side plaintext
 * capture: they are the last two records of the compared ciphertext, a
 * 4-byte Close frame (88 02 03 e8) and a 2-byte alert, each plus the
 * 1-byte inner type and 16-byte tag. */
static void test_qmuxgo_ws_close_replay(void) {
  wired_span b = wired_span_of(qmuxws_b_s2c, sizeof qmuxws_b_s2c);
  CHECK(qmuxws_run_a());
  CHECK(qmuxws_log.closes == 1);
  CHECK(qmuxws_log.cause == QXCONN_CAUSE_PEER_CLOSE);
  CHECK(qmuxws_log.code == 0x2a);
  CHECK(qmuxws_run_b());
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.got, qmuxws_log.got_n), qmuxws_close_me));
  CHECK(qmuxws_log.closes == 1);
  CHECK(qmuxws_log.cause == QXCONN_CAUSE_LOCAL);
  CHECK(qmuxws_log.code == QMUXWS_SRV_CODE);
  CHECK(qmuxws_rec_from_end(b, 1) == 4 + 1 + 16); /* Close 1000 */
  CHECK(qmuxws_rec_from_end(b, 0) == 2 + 1 + 16); /* close_notify */
}

/* RFC 7301 3.1 / draft-lcurley-qmux-websocket-01 3.1: qmux-go with no
 * ALPN extension at all (qmuxgo_ws_noalpn_golden.h) still upgrades: the
 * server's bytes equal the capture, the 101 names qmux-02.moqt-22, and
 * the subprotocol alone picks the native ALPN moqt-22. */
static void test_qmuxgo_ws_no_alpn_replay(void) {
  wired_span pt = wired_span_of(qmuxws_n_pt_s2c, sizeof qmuxws_n_pt_s2c);
  CHECK(qmuxws_replay(
      qmuxws_n_c2s, sizeof qmuxws_n_c2s, qmuxws_n_s2c, sizeof qmuxws_n_s2c));
  CHECK(qmuxws_log.ready == 1 && qmuxws_log.ws == 1);
  CHECK(wired_span_eq_cstr(
      wired_span_of(qmuxws_log.native, qmuxws_log.native_n), "moqt-22"));
  CHECK(qmuxws_pt_has(pt, (const u8*)"HTTP/1.1 101 ", 13));
  CHECK(qmuxws_pt_has(
      pt, (const u8*)"Sec-WebSocket-Protocol: qmux-02.moqt-22\r\n", 41));
  CHECK(qmuxws_log.closes == 1 && qmuxws_log.code == 0x2a);
}

void test_qxsrv_qmuxgo_ws(void) {
  test_qmuxgo_ws_upgrade_replay();
  test_qmuxgo_ws_tp_message_replay();
  test_qmuxgo_ws_stream_replay();
  test_qmuxgo_ws_datagram_replay();
  test_qmuxgo_ws_ping_replay();
  test_qmuxgo_ws_close_replay();
  test_qmuxgo_ws_no_alpn_replay();
}
