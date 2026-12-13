#ifndef TESTS_QXCONN_FIXTURE_H
#define TESTS_QXCONN_FIXTURE_H

#include "common/bytes/util/bytes.h"
#include "common/bytes/varint/varint.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/qmux/conn/qxconn.h"
#include "transport/qmux/rec/qxrec.h"

/* Shared qxconn test helpers: an event log, transport parameters, record
 * walking and qxct_pump (one endpoint's output into the other). */

/* What the callbacks saw. */
typedef struct {
  int ready;
  int closes;
  int cause;
  u64 code;
  u8  reason[16];
  usz reason_n;
  int other; /* stream/reset/stop/datagram callbacks */
} qxct_log;

static void qxct_on_stream(void* ctx, u64 sid, wired_span d, int fin) {
  (void)sid, (void)d, (void)fin;
  ((qxct_log*)ctx)->other++;
}

static void qxct_on_code(void* ctx, u64 sid, u64 code) {
  (void)sid, (void)code;
  ((qxct_log*)ctx)->other++;
}

static void qxct_on_dgram(void* ctx, wired_span d) {
  (void)d;
  ((qxct_log*)ctx)->other++;
}

static void qxct_on_ready(void* ctx) { ((qxct_log*)ctx)->ready++; }

static void qxct_on_close(void* ctx, int cause, u64 code, wired_span r) {
  qxct_log* l = ctx;
  l->closes++;
  l->cause    = cause;
  l->code     = code;
  l->reason_n = r.n < sizeof l->reason ? r.n : sizeof l->reason;
  bytes_memcpy(l->reason, r.p, l->reason_n);
}

static const qxconn_ev qxct_ev = {
    qxct_on_stream, qxct_on_code,  qxct_on_code,
    qxct_on_dgram,  qxct_on_ready, qxct_on_close,
};

/* MoQT-over-QMux parameters (plan Global Constraints) with idle_ms. */
static qxtp qxct_tp(u64 idle_ms) {
  qxtp tp = {
      .max_idle_timeout_ms                 = idle_ms,
      .initial_max_data                    = 1048576,
      .initial_max_stream_data_bidi_local  = 262144,
      .initial_max_stream_data_bidi_remote = 262144,
      .initial_max_stream_data_uni         = 262144,
      .initial_max_streams_bidi            = 100,
      .initial_max_streams_uni             = 100,
      .max_record_size                     = QXREC_MAX,
  };
  return tp;
}

/* The Frames of the record at o->p[*off], advancing *off past it; an empty
 * span when no complete record is there. */
static wired_span qxct_rec(const wired_obuf* o, usz* off) {
  wired_span all = wired_span_of(o->p, o->len);
  u64        n   = 0;
  usz        at  = *off;
  if (!varint_take(all, &at, &n) || n > o->len - at) {
    return wired_span_of(0, 0);
  }
  *off = at + n;
  return wired_span_of(o->p + at, n);
}

/* Decode the CONNECTION_CLOSE that is the whole of out's only record. */
static int qxct_close_of(const wired_obuf* out, conn_close_frame* f) {
  usz        off = 0;
  wired_span fr  = qxct_rec(out, &off);
  return fr.n && off == out->len && frame_get_conn_close(fr.p, fr.n, f) == fr.n;
}

/* qxct_pump's record sink. */
typedef struct {
  qxconn*     dst;
  wired_obuf* reply;
  u64         now;
} qxct_sink;

static int qxct_sink_rec(void* ctx, wired_span frames) {
  qxct_sink* s = ctx;
  qxconn_on_record(s->dst, frames, s->reply, s->now);
  return 1;
}

/* qxrec_rx is 16 KiB: static, shared by every pump. */
static qxrec_rx qxct_rx;

/* Feed every record in src to dst at now; dst's output goes to reply.
 * Returns 1 when src parsed as whole records. */
static int qxct_pump(
    const wired_obuf* src, qxconn* dst, wired_obuf* reply, u64 now) {
  qxct_sink s = {dst, reply, now};
  return qxrec_rx_init(&qxct_rx, QXREC_MAX) &&
         qxrec_feed(
             &qxct_rx, wired_span_of(src->p, src->len), qxct_sink_rec, &s) &&
         qxct_rx.have == 0;
}

#endif
