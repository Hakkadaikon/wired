#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "common/bytes/varint/varint.h"

/* QMux over WebSocket on the TCP side (draft-lcurley-qmux-websocket-01):
 * an http/1.1 connection sends the RFC 6455 4.2 upgrade request; a 101
 * names one qmux-02.<alpn> subprotocol and QMux starts, each record
 * leaving as one binary message with its Size dropped and each received
 * message going to qxconn (4). The close is CONNECTION_CLOSE, a Close
 * frame and close_notify (6), then a bounded drain until the peer's
 * Close (RFC 6455 7.1.1), and the TCP close. */

/* Bytes of the 101 (about 160 plus the picked token). */
#define QXSRV_WS_RESP_MAX 512
/* A normalized Origin: scheme, a DNS name (at most 253) and a port. */
#define QXSRV_WS_ORIGIN_MAX 300

void qxsrv_ws_begin(qxsrv_conn* c) {
  c->phase       = QXSRV_WS_HEAD;
  c->deadline_ms = c->now_ms + WSHS_HEAD_TIMEOUT_MS;
  c->head_n      = 0;
  c->head_scan   = 0;
}

/* The error status, then close_notify and the TCP close (RFC 9112 9.6). */
static void qxsrv_ws_refuse(qxsrv_conn* c, wshs_verdict v) {
  u8         b[QXSRV_WS_RESP_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  wshs_put_status(&o, v);
  qxsrv_seal(c, &o);
  c->hangup      = 1;
  c->phase       = QXSRV_DRAIN;
  c->deadline_ms = c->now_ms + QXSRV_DRAIN_MS;
}

void qxsrv_ws_reap(qxsrv* q, qxsrv_conn* c) {
  (void)q;
  if (c->now_ms >= c->deadline_ms) {
    qxsrv_ws_refuse(c, WSHS_408);
  }
}

/* The resource name is the path; a query does not select another. */
int qxsrv_path_is(const char* path, wired_span target) {
  wired_span p = bytes_sub(target, 0, bytes_find(target, 0, '?'));
  return path &&
         bytes_span_eq(p, wired_span_of((const u8*)path, wired_cstr_len(path)));
}

/* RFC 6454 6.2 form; an absent Origin (a native client) stays empty. */
static int qxsrv_ws_norm(wired_span origin, wired_obuf* o) {
  return origin.n == 0 || wshs_origin_norm(origin, o);
}

/* RFC 6455 4.2.2 / 10.2: the app's verdict on the normalized Origin (an
 * Origin that does not normalize, e.g. "null", is refused); no check
 * registered accepts all. */
int qxsrv_origin_ok(const qxsrv* q, wired_span origin, wired_span host) {
  const srvrun_cfg* cfg = q->cfg;
  u8                b[QXSRV_WS_ORIGIN_MAX];
  wired_obuf        o = obuf_of(b, sizeof b);
  if (!cfg->wt_origin_check) {
    return 1;
  }
  if (!qxsrv_ws_norm(origin, &o)) {
    return 0;
  }
  return cfg->wt_origin_check(
             cfg->wt_origin_ctx, wired_span_of(b, o.len), host) != 0;
}

/* draft-lcurley-qmux-websocket-01 3.1: a supported token or no upgrade. */
static wshs_verdict qxsrv_ws_app_ok(
    const qxsrv* q, qxsrv_conn* c, const wshs_req* r, wired_span* tok) {
  if (!qxsrv_origin_ok(q, r->origin, r->host)) {
    return WSHS_403;
  }
  return wshs_pick(r, q->ws_alpns, q->ws_n, tok, &c->ws_alpn) ? WSHS_OK
                                                              : WSHS_400;
}

static wshs_verdict qxsrv_ws_check(
    const qxsrv* q, qxsrv_conn* c, const wshs_req* r, wired_span* tok) {
  return qxsrv_path_is(q->ws_path, r->target) ? qxsrv_ws_app_ok(q, c, r, tok)
                                              : WSHS_404;
}

/* RFC 6455 4.2.2: the 101, then QMux (our transport parameters as the
 * first message). */
static void qxsrv_ws_accept(
    qxsrv* q, qxsrv_conn* c, const wshs_req* r, wired_span tok) {
  u8         acc[28];
  u8         b[QXSRV_WS_RESP_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  wshs_accept_key(r->key, acc);
  wshs_put_101(&o, acc, tok);
  qxsrv_seal(c, &o);
  c->ws        = 1;
  c->ws_target = r->target;
  wsconn_init(&c->wsc, QXREC_MAX);
  qxsrv_qmux_begin(q, c);
}

static void qxsrv_ws_decide(
    qxsrv* q, qxsrv_conn* c, wshs_verdict v, const wshs_req* r) {
  wired_span tok = {0, 0};
  if (v == WSHS_OK) {
    v = qxsrv_ws_check(q, c, r, &tok);
  }
  if (v == WSHS_OK) {
    qxsrv_ws_accept(q, c, r, tok);
    return;
  }
  qxsrv_ws_refuse(c, v);
}

/* Bytes after the head are dropped: the client must wait for the 101
 * before it sends more (RFC 6455 4.1). */
void qxsrv_ws_head(qxsrv* q, qxsrv_conn* c, wired_span app) {
  usz          k = (usz)u64_min(app.n, WSHS_HEAD_MAX - c->head_n);
  wshs_req     r;
  wshs_verdict v;
  bytes_memcpy(c->head + c->head_n, app.p, k);
  c->head_n += k;
  if (qxsrv_post_is(q, c)) {
    qxsrv_post_head(q, c, bytes_sub(app, k, app.n));
    return;
  }
  v = wshs_parse(wired_span_of(c->head, c->head_n), &c->head_scan, &r);
  if (v != WSHS_NEED_MORE) {
    qxsrv_ws_decide(q, c, v, &r);
  }
}

/* One message is one record's Frames (4); an empty one is a no-op,
 * counted as a Size-0 record would be (draft-ietf-quic-qmux-02 12.2). */
static int qxsrv_ws_msg(void* ctx, wired_span frames) {
  if (frames.n == 0) {
    qxsrv_empties(ctx, 1);
    return 1;
  }
  return qxsrv_on_rec(ctx, frames);
}

/* A message over our max_record_size is FRAME_ENCODING_ERROR as on TCP
 * (draft-ietf-quic-qmux-02 3.2); any other WebSocket failure is a
 * connection error (draft-lcurley-qmux-websocket-01 4.1). */
static u64 qxsrv_ws_err(u16 code) {
  return code == 1009 ? ERR_FRAME_ENCODING_ERROR : ERR_PROTOCOL_VIOLATION;
}

/* The due Pong and Close, as the ring has room; what does not fit stays
 * due (RFC 6455 5.5.3: only the latest Ping needs a Pong). */
void qxsrv_ws_flush(qxsrv_conn* c) {
  u8         b[WSCONN_OUT_MAX];
  wired_obuf o = obuf_of(b, (usz)u64_min(sizeof b, qxsrv_op_room(c)));
  wsconn_feed(&c->wsc, wired_span_of(0, 0), &o, qxsrv_ws_msg, c, c->now_ms);
  qxsrv_seal(c, &o);
}

/* Records first (their output takes ring room), then what wsconn has
 * due; the CONNECTION_CLOSE message goes before the failure Close (6). */
void qxsrv_ws_app(qxsrv_conn* c, wired_span app) {
  u8         b[1];
  wired_obuf none = obuf_of(b, 0);
  wsconn_feed(&c->wsc, app, &none, qxsrv_ws_msg, c, c->now_ms);
  if (c->wsc.fail) {
    qxsrv_error(c, qxsrv_ws_err(c->wsc.fail));
  }
  qxsrv_ws_flush(c);
}

/* One record of pt at off as a binary message; returns its bytes. */
static usz qxsrv_ws_rec(const wired_obuf* pt, usz off, wired_obuf* o) {
  u64 size = 0;
  usz k    = varint_decode(pt->p + off, pt->len - off, &size);
  size     = u64_min(size, pt->len - off - k);
  wsfr_put(o, WSFR_OP_BINARY, wired_span_of(pt->p + off + k, (usz)size));
  return k ? k + (usz)size : pt->len - off;
}

/* An op's records re-framed: at most half again their bytes (qxsrv_wire
 * in qxsrv_tx.c), and an op stages at most QXSRV_PT_BUF. */
static u8 qxsrv_ws_buf[QXSRV_PT_BUF + QXSRV_PT_BUF / 2];

void qxsrv_ws_seal(qxsrv_conn* c, const wired_obuf* pt) {
  wired_obuf o   = obuf_of(qxsrv_ws_buf, sizeof qxsrv_ws_buf);
  usz        off = 0;
  while (off < pt->len) {
    off += qxsrv_ws_rec(pt, off, &o);
  }
  qxsrv_seal(c, &o);
}
