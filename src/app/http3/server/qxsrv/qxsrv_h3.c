#include "app/http3/core/h3/frame.h"
#include "app/http3/h3qx/h3qx.h"
#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/qpack/qpackdyn/enc_stream.h"

/* HTTP/3 over QMux (H3QX_ALPN): an h3qx-02 slot's qxconn events feed an
 * h3qx connection instead of the MoQT session bridge (qxsrv_bridge.c).
 * ctx is the slot. */

/* h3qx connections at once. h3qx serves the wired_http_handler's
 * endpoints, not the MoQT data path; 8 matches a browser's usual
 * per-host connection limit. One h3qx is ~128 KiB (sizeof 131096), so
 * the pool stays near 1 MiB of BSS beside qxsrv's ~36 MiB (its 40 MiB
 * budget holds). */
#define QXSRV_H3_CONNS 8

/** One pooled h3qx connection and the slot (at a generation) it serves.
 * views: owner=static */
typedef struct {
  qxsrv_conn* owner; /**< 0 = free; stale once its gen moved on */
  u32         gen;   /**< owner->sess.gen when claimed */
  h3qx        h;
} qxsrv_h3_slot;

static qxsrv_h3_slot qxsrv_h3_pool[QXSRV_H3_CONNS];

static int qxsrv_h3_mine(const qxsrv_h3_slot* e, const qxsrv_conn* c) {
  return e->owner == c && e->gen == c->sess.gen;
}

static qxsrv_h3_slot* qxsrv_h3_of(qxsrv_conn* c) {
  for (usz i = 0; i < QXSRV_H3_CONNS; i++) {
    if (qxsrv_h3_mine(&qxsrv_h3_pool[i], c)) {
      return &qxsrv_h3_pool[i];
    }
  }
  return 0;
}

/* Free, or left behind by a dropped slot whose generation moved on. */
static int qxsrv_h3_stale(const qxsrv_h3_slot* e) {
  return !e->owner || e->owner->sess.gen != e->gen;
}

static qxsrv_h3_slot* qxsrv_h3_claim(qxsrv_conn* c) {
  for (usz i = 0; i < QXSRV_H3_CONNS; i++) {
    if (qxsrv_h3_stale(&qxsrv_h3_pool[i])) {
      qxsrv_h3_pool[i].owner = c;
      qxsrv_h3_pool[i].gen   = c->sess.gen;
      return &qxsrv_h3_pool[i];
    }
  }
  return 0;
}

/* The peer's transport parameters arrived: open the HTTP/3 control and
 * QPACK streams (RFC 9114 6.2.1). */
static void qxsrv_h3_ready(void* ctx) {
  qxsrv_conn*    c = ctx;
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  if (!e) {
    return;
  }
  o = qxsrv_pt(c);
  if (!h3qx_start(&e->h, &c->qx, e->h.wtcfg != 0, &o)) {
    c->gone = 1;
  }
  qxsrv_pt_end(c, &o);
}

static void qxsrv_h3_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn*    c = ctx;
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  if (!e) {
    return;
  }
  o = qxsrv_pt(c);
  h3qx_on_stream(&e->h, &c->qx, sid, d, fin, &o);
  qxsrv_pt_end(c, &o);
}

static void qxsrv_h3_reset(void* ctx, u64 sid, u64 code) {
  qxsrv_conn*    c = ctx;
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  if (!e) {
    return;
  }
  o = qxsrv_pt(c);
  if (!h3qx_wt_reset(&e->h, &c->qx, sid, code, 0, &o)) {
    h3qx_abort(&e->h, &c->qx, sid, &o);
  }
  qxsrv_pt_end(c, &o);
}

/* RFC 9000 3.5: qxconn answers with RESET_STREAM after this returns; a
 * WebTransport stream's app is told as for a reset (the QMux bridge's
 * rule), a request slot lets go of the stream. */
static void qxsrv_h3_stop(void* ctx, u64 sid, u64 code) {
  qxsrv_conn*    c = ctx;
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  if (!e) {
    return;
  }
  o = qxsrv_pt(c);
  if (!h3qx_wt_reset(&e->h, &c->qx, sid, code, 1, &o)) {
    h3qx_stop(&e->h, sid);
  }
  qxsrv_pt_end(c, &o);
}

static void qxsrv_h3_dgram(void* ctx, wired_span d) {
  qxsrv_h3_slot* e = qxsrv_h3_of(ctx);
  if (e) {
    h3qx_wt_dgram(&e->h, d);
  }
}

void qxsrv_h3_tick(qxsrv_conn* c) {
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  if (!e) {
    return;
  }
  o = qxsrv_pt(c);
  h3qx_tick(&e->h, &c->qx, &o);
  qxsrv_pt_end(c, &o);
}

int qxsrv_h3_wt_close(qxsrv_conn* c, u32 code, wired_span reason) {
  qxsrv_h3_slot* e = qxsrv_h3_of(c);
  wired_obuf     o;
  int            ok;
  if (!e) { /* closing already freed the slot: 1, as qxsrv_close says */
    return qxconn_state(&c->qx) >= QXCONN_ST_CLOSING;
  }
  o  = qxsrv_pt(c);
  ok = h3qx_wt_end(&e->h, &c->qx, code, reason, &o);
  qxsrv_pt_end(c, &o);
  return ok;
}

static void qxsrv_h3_close(void* ctx, int cause, u64 code, wired_span r) {
  qxsrv_h3_slot* e = qxsrv_h3_of(ctx);
  (void)cause, (void)code, (void)r;
  if (e) {
    h3qx_wt_close(&e->h);
    e->owner = 0;
  }
}

static const qxconn_ev qxsrv_h3_ev = {
    qxsrv_h3_stream, qxsrv_h3_reset, qxsrv_h3_stop,
    qxsrv_h3_dgram,  qxsrv_h3_ready, qxsrv_h3_close,
};

/* With WebTransport (wt_on_session registered): credit for the session's
 * own streams (H3QX_WT_STREAMS) and the base MoQT datagram size, which
 * RFC 9297 2.1.1 needs before H3_DATAGRAM may be advertised. WT streams
 * inherit HTTP/3's per-stream credit below: H3QX_REQ_BUF (16384) per
 * bidi stream, QDYN_ENCRX_CAP (49152) per uni stream; the connection
 * credit (base) bounds them together. */
static void qxsrv_h3_tp_wt(qxtp* tp, const qxtp* base) {
  tp->initial_max_streams_uni += H3QX_WT_STREAMS;
  tp->initial_max_streams_bidi += H3QX_WT_STREAMS;
  tp->max_datagram_frame_size = base->max_datagram_frame_size;
}

/* The h3qx transport parameters: the MoQT ones (idle timeout, connection
 * data, record size) with HTTP/3's stream shape -- the client's control
 * + QPACK encoder + decoder uni streams (RFC 9114 6.2), request streams
 * bounded by the h3qx slots, each request stream by its buffer, and the
 * encoder stream by the decoder's reassembly window. */
static qxtp qxsrv_h3_tp(const qxtp* base, int wt) {
  qxtp tp                                = *base;
  tp.initial_max_streams_uni             = H3QX_UNIS + H3QX_UNIS_EXTRA;
  tp.initial_max_streams_bidi            = H3QX_REQS;
  tp.initial_max_stream_data_bidi_remote = H3QX_REQ_BUF;
  tp.initial_max_stream_data_bidi_local  = H3QX_REQ_BUF;
  tp.initial_max_stream_data_uni         = QDYN_ENCRX_CAP;
  tp.max_datagram_frame_size             = 0; /* HTTP datagrams: WT only */
  if (wt) {
    qxsrv_h3_tp_wt(&tp, base);
  }
  return tp;
}

void qxsrv_h3_begin(qxsrv* q, qxsrv_conn* c) {
  int            wt = q->cfg->wt_on_session != 0;
  qxtp           tp = qxsrv_h3_tp(&q->local, wt);
  qxsrv_h3_slot* e;
  qxsrv_qmux_launch(q, c, &tp, &qxsrv_h3_ev);
  e = qxsrv_h3_claim(c);
  if (!e) {
    /* no free h3qx: refuse so the client can retry later rather than
     * hang (H3_REQUEST_REJECTED); grow QXSRV_H3_CONNS if h3qx ever
     * serves that many at once */
    wired_obuf o = qxsrv_pt(c);
    qxconn_close(&c->qx, H3_REQUEST_REJECTED, wired_span_of(0, 0), &o);
    qxsrv_pt_end(c, &o);
    return;
  }
  h3qx_init(&e->h, q->cfg->http, q->cfg->ctx);
  e->h.peer = c->peer;
  if (wt) {
    h3qx_wt_enable(&e->h, q->cfg, &c->sess);
  }
}
