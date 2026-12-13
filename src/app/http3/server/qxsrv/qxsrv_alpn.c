#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "tls/ext/stp/server_tp.h"

/* ALPN routing and the MoQT-over-QMux configuration (draft-ietf-quic-qmux-02
 * 8.1, 5): an application's QMux ALPN is its QUIC ALPN plus "qx". */

static int qxsrv_lit(wired_span s, usz from, const char* lit, usz n) {
  return bytes_span_eq(
      bytes_sub(s, from, from + n), wired_span_of((const u8*)lit, n));
}

/* moqt-NNqx: "moqt-", at least one draft character, "qx". */
static int qxsrv_moqt_qx(wired_span a) {
  return a.n > 7 && qxsrv_lit(a, 0, "moqt-", 5) &&
         qxsrv_lit(a, a.n - 2, "qx", 2);
}

int qxsrv_alpn_native(wired_span alpn, wired_span* native) {
  int ok  = qxsrv_moqt_qx(alpn);
  *native = wired_span_of(alpn.p, ok ? alpn.n - 2 : 0);
  return ok;
}

int qxsrv_routes_qmux(const qxsrv_conn* c) {
  wired_span native;
  return qxsrv_alpn_native(tlss_alpn(&c->tls), &native);
}

/* The MoQT-over-QMux parameters; max_idle_timeout is the value srvrun
 * advertises over QUIC (RFC 9000 10.1). */
qxtp qxsrv_moqt_tp(const wired_srvboot_id* id) {
  stp_limits lim = {.max_idle_timeout = id->idle_timeout_ms};
  qxtp       tp  = {
      .max_idle_timeout_ms                 = stp_idle_timeout_ms(&lim),
      .initial_max_data                    = 1048576,
      .initial_max_stream_data_bidi_local  = 262144,
      .initial_max_stream_data_bidi_remote = 262144,
      .initial_max_stream_data_uni         = 262144,
      .initial_max_streams_bidi            = 100,
      .initial_max_streams_uni             = 100,
      .max_record_size                     = QXREC_MAX,
      .max_datagram_frame_size             = QXREC_MAX,
      .reset_stream_at                     = 1};
  return tp;
}
