#include "app/http3/core/h3/stream_type.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "app/qpack/qpackdyn/enc_stream.h"

/* HTTP/3 over QMux: connection setup, stream classification (RFC 9114
 * 6.2), the peer's SETTINGS-first check (6.2.1) and its QPACK encoder
 * stream (RFC 9204 4.2), applied in arrival order -- over QMux the
 * decoder is never blocked (draft-kazuho-httpbis-http3-over-qmux-00
 * 3.1). */

void h3qx_init(h3qx* h, wired_http_handler http, void* http_ctx) {
  bytes_memset(h, 0, sizeof *h);
  wired_h3srv_state_init(&h->h3, DEFAULT_QPACK_MAX_TABLE_CAP);
  h->http     = http;
  h->http_ctx = http_ctx;
}

/* One of our uni streams carrying only its type byte (RFC 9114 6.2). */
static i64 h3qx_uni_open(qxconn* c, u8 type, wired_obuf* out) {
  i64 sid = qxconn_open(c, 0);
  u8  b   = type;
  if (sid < 0 || !qxconn_send(c, (u64)sid, wired_span_of(&b, 1), 0, out)) {
    return -1;
  }
  return sid;
}

static int h3qx_start_qpack(h3qx* h, qxconn* c, wired_obuf* out) {
  i64 dec;
  if (h3qx_uni_open(c, H3_STREAM_QPACK_ENCODER, out) < 0) {
    return 0;
  }
  dec        = h3qx_uni_open(c, H3_STREAM_QPACK_DECODER, out);
  h->dec_sid = (u64)dec;
  return dec >= 0;
}

/* RFC 9114 6.2.1: the control stream, SETTINGS first. */
static int h3qx_ctrl_open(h3qx* h, qxconn* c, int wt, wired_obuf* out) {
  u8         buf[H3SETTINGS_CONTROL_STREAM_MAX];
  wired_obuf cb  = obuf_of(buf, sizeof buf);
  i64        sid = qxconn_open(c, 0);
  if (sid < 0 || !wired_h3srv_open_control(&h->h3, wt, &cb)) {
    return 0;
  }
  return qxconn_send(c, (u64)sid, wired_span_of(cb.p, cb.len), 0, out);
}

int h3qx_start(h3qx* h, qxconn* c, int wt, wired_obuf* out) {
  return h3qx_ctrl_open(h, c, wt, out) && h3qx_start_qpack(h, c, out);
}

void h3qx_dec_flush(h3qx* h, qxconn* c, wired_obuf* out) {
  u8         buf[QDYN_DEC_OUT_MAX];
  wired_obuf b       = obuf_of(buf, sizeof buf);
  u64        inserts = h->h3.qdyn.dropped + h->h3.qdyn.count;
  usz        n       = qdyn_dec_pending(&h->h3.qdec, inserts, &b);
  if (n && qxconn_send(c, h->dec_sid, wired_span_of(b.p, b.len), 0, out)) {
    qdyn_dec_sent(&h->h3.qdec, inserts);
  }
}

static void h3qx_h3_stream(
    h3qx* h, qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out) {
  if ((sid & 3) == 0) { /* client bidi: a request (RFC 9114 4.1) */
    h3qx_request(h, c, sid, data, fin, out);
  }
  if ((sid & 3) == 2) { /* client uni (RFC 9114 6.2) */
    h3qx_uni(h, c, sid, data, fin, out);
  }
}

void h3qx_abort(h3qx* h, qxconn* c, u64 sid, wired_obuf* out) {
  if ((sid & 3) == 2) { /* a peer uni stream (h3qx_uni.c) */
    h3qx_uni_reset(h, c, sid, out);
    return;
  }
  if ((sid & 3) == 0) { /* a request (h3qx_req.c) */
    h3qx_abort_req(h, c, sid, out);
  }
}

int h3qx_on_stream(
    h3qx* h, qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out) {
  if (!h3qx_wt_stream(h, c, sid, data, fin, out)) { /* WT goes to the app */
    h3qx_h3_stream(h, c, sid, data, fin, out);
  }
  return qxconn_state(c) == QXCONN_ST_OPEN;
}
