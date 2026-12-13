#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/http3/server/srvrun/srvrun_impl_protos2.h"
#include "app/rawquic/rawq.h"

/* The session bridge: a moqt-NNqx connection is one implicit session
 * (&slot->sess), told to the app like a raw-QUIC one (raw_on_session with
 * the native ALPN, draft-ietf-quic-qmux-02 8.1); its events then reach the
 * same wt_on_* callbacks. ctx is the slot. */

static const srvrun_cfg* qxsrv_br_cfg(void) { return qxsrv_active()->cfg; }

/* The peer's transport parameters arrived: the session exists. It is
 * established (ops reach it, its end is told) only once the app is told
 * about it, and then counted in wt_usage.sessions. */
static void qxsrv_br_ready(void* ctx) {
  qxsrv_conn*       c = ctx;
  wired_srvrun_env* e = qxsrv_br_cfg()->env;
  wired_span        native;
  if (!e->raw_on_session) {
    return;
  }
  wired_wt_session_init(&c->sess, RAWQ_NO_CONNECT_ID); /* keeps gen */
  wired_wt_session_establish(&c->sess);
  e->wt_usage.sessions++;
  qxsrv_alpn_native(tlss_alpn(&c->tls), &native);
  e->raw_on_session(e->raw_session_ctx, &c->sess, native);
}

static void qxsrv_br_stream(void* ctx, u64 sid, wired_span d, int fin) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  if (cfg->wt_on_stream_data) {
    cfg->wt_on_stream_data(cfg->wt_stream_data_ctx, &c->sess, sid, d, fin);
  }
}

static void qxsrv_br_dgram(void* ctx, wired_span d) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  if (cfg->wt_on_datagram) {
    cfg->wt_on_datagram(cfg->wt_datagram_ctx, &c->sess, d);
  }
}

/* RESET_STREAM and STOP_SENDING, mapped as on raw QUIC (WTH3-040). */
static void qxsrv_br_reset(void* ctx, u64 sid, u64 code) {
  qxsrv_conn*       c   = ctx;
  const srvrun_cfg* cfg = qxsrv_br_cfg();
  u32               app = 0;
  int               map = rawq_reset_code_in(1, code, &app);
  if (cfg->wt_on_stream_reset) {
    cfg->wt_on_stream_reset(cfg->wt_stream_reset_ctx, &c->sess, sid, map, app);
  }
}

/* Every cause (IDLE, PEER_CLOSE, ERROR, LOCAL, ABRUPT, TRANSPORT_CLOSE)
 * ends the session the same way: wt_on_session_close once, only for a
 * session raw_on_session was told about. */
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
