#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/http3/server/srvrun/srvrun_impl_protos2.h"
#include "app/rawquic/rawq.h"

/* The session bridge: a moqt-NNqx connection is one implicit session
 * (&slot->sess), told to the app like a raw-QUIC one (raw_on_session with
 * the native ALPN, draft-ietf-quic-qmux-02 8.1), or, over WebSocket with
 * wt_on_session set, like a WebTransport one (the GET request-target as
 * path, the native ALPN as protocol), since a browser sends no SETUP
 * AUTHORITY/PATH; its events then reach the same wt_on_* callbacks. ctx
 * is the slot. */

static const srvrun_cfg* qxsrv_br_cfg(void) { return qxsrv_active()->cfg; }

static int qxsrv_br_wt(const srvrun_cfg* cfg, const qxsrv_conn* c) {
  return c->ws && cfg->wt_on_session;
}

/* 1 when some callback will be told about the session. */
static int qxsrv_br_told(const srvrun_cfg* cfg, const qxsrv_conn* c) {
  return qxsrv_br_wt(cfg, c) || cfg->env->raw_on_session;
}

static void qxsrv_br_tell(const srvrun_cfg* cfg, qxsrv_conn* c) {
  wired_srvrun_env* e = cfg->env;
  if (qxsrv_br_wt(cfg, c)) {
    cfg->wt_on_session(
        cfg->wt_session_ctx, &c->sess, c->ws_target, qxsrv_native(c));
    return;
  }
  e->raw_on_session(e->raw_session_ctx, &c->sess, qxsrv_native(c));
}

/* The peer's transport parameters arrived: the session exists. It is
 * established (ops reach it, its end is told) only once the app is told
 * about it, and then counted in wt_usage.sessions. */
static void qxsrv_br_ready(void* ctx) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  if (!qxsrv_br_told(cfg, c)) {
    return;
  }
  wired_wt_session_init(&c->sess, RAWQ_NO_CONNECT_ID); /* keeps gen */
  wired_wt_session_establish(&c->sess);
  cfg->env->wt_usage.sessions++;
  qxsrv_br_tell(cfg, c);
}

/* Stream events reach the app only for a session it was told about
 * (qxsrv_br_ready), as qxsrv_br_close does. */
static int qxsrv_br_live(const qxsrv_conn* c) {
  return c->sess.state == WIRED_WT_ESTABLISHED;
}

static void qxsrv_br_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  if (cfg->wt_on_stream_data && qxsrv_br_live(c)) {
    cfg->wt_on_stream_data(cfg->wt_stream_data_ctx, &c->sess, sid, d, fin);
  }
}

static void qxsrv_br_dgram(void* ctx, wired_span d) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  if (cfg->wt_on_datagram && qxsrv_br_live(c)) {
    cfg->wt_on_datagram(cfg->wt_datagram_ctx, &c->sess, d);
  }
}

/* RESET_STREAM and STOP_SENDING, mapped as on raw QUIC (WTH3-040). */
static void qxsrv_br_reset(void* ctx, u64 sid, u64 code) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  u32               app = 0;
  int               map = rawq_reset_code_in(1, code, &app);
  if (cfg->wt_on_stream_reset && qxsrv_br_live(c)) {
    cfg->wt_on_stream_reset(cfg->wt_stream_reset_ctx, &c->sess, sid, map, app);
  }
}

/* Every cause (IDLE, PEER_CLOSE, ERROR, LOCAL, ABRUPT, TRANSPORT_CLOSE)
 * ends the session the same way: wt_on_session_close once, only for a
 * session the app was told about. */
static void qxsrv_br_close(void* ctx, int cause, u64 code, wired_span r) {
  qxsrv_conn* c = ctx;
  (void)cause, (void)code, (void)r;
  if (c->sess.state == WIRED_WT_ESTABLISHED) {
    c->sess.state = WIRED_WT_CLOSED;
    srvrun_notify_wt_close(qxsrv_br_cfg(), &c->sess);
  }
}

const qxconn_ev qxsrv_bridge_ev = {
    qxsrv_br_stream, qxsrv_br_reset, qxsrv_br_reset,
    qxsrv_br_dgram,  qxsrv_br_ready, qxsrv_br_close,
};
