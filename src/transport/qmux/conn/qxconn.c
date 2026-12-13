#include "transport/qmux/conn/qxconn.h"

#include "common/bytes/util/bytes.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/dispatch.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/pipeline/framewalk.h"
#include "transport/qmux/conn/qxconn_impl.h"
#include "transport/qmux/rec/qxrec.h"

/* QMux connection: first frame and frame dispatch
 * (draft-ietf-quic-qmux-02 4, 4.2). */

/* Dispatch index: frame_classify() kinds, then the QMux frames. */
enum { QXCONN_K_TP = FK_KIND_COUNT, QXCONN_K_PING, QXCONN_K_COUNT };

void qxconn_init(
    qxconn*          c,
    int              is_server,
    const qxtp*      local,
    const qxconn_ev* ev,
    void*            ctx,
    u64              now_ms,
    u64              tp_timeout_ms) {
  bytes_memset(c, 0, sizeof *c);
  c->local                = *local;
  c->peer.max_record_size = QXREC_DEFAULT_SIZE; /* until the peer's (5.2) */
  c->ext.datagram         = local->max_datagram_frame_size != 0;
  c->ext.reset_stream_at  = local->reset_stream_at;
  c->ev                   = ev;
  c->ctx                  = ctx;
  c->is_server            = is_server;
  c->start_ms             = now_ms;
  c->last_ms              = now_ms;
  c->tp_timeout_ms        = tp_timeout_ms;
}

void qxconn_fail(qxconn* c, u64 err, u64 type) {
  c->failed   = 1;
  c->err      = err;
  c->err_type = type;
}

static int qxconn_put_any(
    const qxconn* c, wired_obuf* out, const wired_obuf* f) {
  return qxrec_put(out, wired_span_of(f->p, f->len), c->peer.max_record_size) !=
         0;
}

/* 4.2: our QX_TRANSPORT_PARAMETERS go first, so nothing else is written
 * before qxconn_start. */
int qxconn_put_rec(const qxconn* c, wired_obuf* out, const wired_obuf* f) {
  return c->started && qxconn_put_any(c, out, f);
}

int qxconn_start(qxconn* c, wired_obuf* out) {
  u8         b[QXCONN_CTRL_MAX];
  wired_obuf f = obuf_of(b, sizeof b);
  if (c->started) {
    return 0;
  }
  qxtp_put_frame(&f, &c->local);
  c->started = qxconn_put_any(c, out, &f);
  return c->started;
}

static void qxconn_rx_pad(qxconn_rx* r) {
  if (!qxmon_padding(&r->c->mon, 1, r->now)) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, r->type);
    return;
  }
  r->off += r->tl;
}

static int qxconn_len_bad(usz len, usz left) { return len == 0 || len > left; }

/* shortcut: accepted and ignored, skipped by the frame's measured length
 * (STREAM without LEN and DATAGRAM 0x30 run to the record end, 3.2); a
 * malformed or truncated frame is FRAME_ENCODING_ERROR (3.2). Task 10
 * (streams, flow control) and Task 11 (DATAGRAM, RESET_STREAM_AT) replace
 * these entries with real handlers. */
static void qxconn_rx_later(qxconn_rx* r) {
  usz left = r->rec.n - r->off;
  usz len  = framewalk_frame_len(r->type, r->rec.p + r->off, left);
  if (qxconn_len_bad(len, left)) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return;
  }
  r->off += len;
}

/* qxfr_type already rejects these (4); kept so no entry is empty. */
static void qxconn_rx_bad(qxconn_rx* r) {
  qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
}

static void (*const qxconn_on[])(qxconn_rx*) = {
    [FK_UNKNOWN]              = qxconn_rx_bad,
    [FK_PADDING]              = qxconn_rx_pad,
    [FK_PING]                 = qxconn_rx_bad,
    [FK_ACK]                  = qxconn_rx_bad,
    [FK_RESET_STREAM]         = qxconn_rx_later,
    [FK_STOP_SENDING]         = qxconn_rx_later,
    [FK_CRYPTO]               = qxconn_rx_bad,
    [FK_NEW_TOKEN]            = qxconn_rx_bad,
    [FK_STREAM]               = qxconn_rx_later,
    [FK_MAX_DATA]             = qxconn_rx_later,
    [FK_MAX_STREAM_DATA]      = qxconn_rx_later,
    [FK_MAX_STREAMS]          = qxconn_rx_later,
    [FK_DATA_BLOCKED]         = qxconn_rx_later,
    [FK_STREAM_DATA_BLOCKED]  = qxconn_rx_later,
    [FK_STREAMS_BLOCKED]      = qxconn_rx_later,
    [FK_NEW_CONNECTION_ID]    = qxconn_rx_bad,
    [FK_RETIRE_CONNECTION_ID] = qxconn_rx_bad,
    [FK_PATH_CHALLENGE]       = qxconn_rx_bad,
    [FK_PATH_RESPONSE]        = qxconn_rx_bad,
    [FK_CONNECTION_CLOSE]     = qxconn_rx_close,
    [FK_HANDSHAKE_DONE]       = qxconn_rx_bad,
    [FK_DATAGRAM]             = qxconn_rx_later,
    [FK_RESET_STREAM_AT]      = qxconn_rx_later,
    [QXCONN_K_TP]             = qxconn_rx_tp,
    [QXCONN_K_PING]           = qxconn_rx_ping,
};
_Static_assert(
    sizeof qxconn_on / sizeof qxconn_on[0] == QXCONN_K_COUNT &&
        QXCONN_K_TP == FK_RESET_STREAM_AT + 1,
    "qxconn_on needs a handler for every frame_kind");

static usz qxconn_kind(u64 t) {
  return t == QXFR_TYPE_TP ? QXCONN_K_TP
         : qxfr_is_ping(t) ? QXCONN_K_PING
                           : (usz)frame_classify(t);
}

/* 4.2: until the peer's QX_TRANSPORT_PARAMETERS, nothing else may come
 * (PADDING included, except over WebSocket). */
static int qxconn_pre_tp_ok(const qxconn* c, u64 t) {
  return t == QXFR_TYPE_TP || (c->ws && t == FRAME_PADDING);
}

static int qxconn_gate(const qxconn* c, u64 t) {
  return c->st != QXCONN_ST_WAIT_TP || qxconn_pre_tp_ok(c, t);
}

static void qxconn_frame(qxconn_rx* r) {
  qxfr_class k;
  r->type = 0; /* reported as 0 when the type itself is truncated */
  k       = qxfr_type(r->rec, r->off, &r->c->ext, &r->type, &r->tl);
  if (k != QXFR_OK) {
    qxconn_fail(r->c, qxfr_error(k), r->type);
    return;
  }
  if (!qxconn_gate(r->c, r->type)) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, r->type);
    return;
  }
  qxconn_on[qxconn_kind(r->type)](r);
}

static int qxconn_more(const qxconn_rx* r) {
  return r->off < r->rec.n && r->c->st < QXCONN_ST_CLOSING && !r->c->failed;
}

/* 12.2: a flood of small records is a connection error. */
static void qxconn_walk(qxconn_rx* r) {
  if (!qxmon_record(&r->c->mon, r->rec.n, r->now)) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, 0);
  }
  while (qxconn_more(r)) {
    qxconn_frame(r);
  }
}

static void qxconn_after(qxconn* c, wired_obuf* out) {
  if (c->failed) {
    qxconn_error_close(c, out);
    return;
  }
  qxconn_flush_ping(c, out);
}

/* 7.2: input after a close is discarded unprocessed; 7.1: a complete
 * record restarts the idle timer. */
int qxconn_on_record(
    qxconn* c, wired_span frames, wired_obuf* out, u64 now_ms) {
  qxconn_rx r = {c, frames, 0, 0, 0, now_ms, out};
  if (c->st >= QXCONN_ST_CLOSING) {
    return 0;
  }
  c->last_ms = now_ms;
  qxconn_walk(&r);
  qxconn_after(c, out);
  return c->st < QXCONN_ST_CLOSING;
}

void qxconn_on_written(qxconn* c, u64 now_ms) { c->last_ms = now_ms; }

u64 qxconn_idle_ms(const qxconn* c) { return c->idle_ms; }

int qxconn_state(const qxconn* c) { return c->st; }

void qxconn_set_ws(qxconn* c) { c->ws = 1; }
