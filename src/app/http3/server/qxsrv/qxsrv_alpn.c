#include "app/http3/h3qx/h3qx.h"
#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "common/bytes/util/lines.h"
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

static int qxsrv_alpns_each(const char* p) {
  int ok = 1;
  while (*p) {
    usz n = cstr_tok_len(p);
    ok &= n == 0 || qxsrv_moqt_qx(wired_span_of((const u8*)p, n));
    p += n + (p[n] == ' ');
  }
  return ok;
}

/* Any other listed id would complete TLS and then be dropped with no
 * alert (qxsrv_qmux_start), so the list is refused up front. */
int qxsrv_alpns_ok(const char* list) { return !list || qxsrv_alpns_each(list); }

int qxsrv_routes_qmux(const qxsrv_conn* c) {
  wired_span native;
  return qxsrv_alpn_native(tlss_alpn(&c->tls), &native);
}

/* draft-kazuho-httpbis-http3-over-qmux-00 4.1: the exact draft id only;
 * bare "h3qx" is never listed, so it ends in alert 120. */
int qxsrv_routes_h3(const qxsrv_conn* c) {
  return bytes_span_eq(
      tlss_alpn(&c->tls),
      wired_span_of((const u8*)H3QX_ALPN, sizeof H3QX_ALPN - 1));
}

static const char qxsrv_h11[] = "http/1.1";

int qxsrv_routes_ws(const qxsrv* q, const qxsrv_conn* c) {
  return q->tls.alpn_absent &&
         bytes_span_eq(
             tlss_alpn(&c->tls),
             wired_span_of((const u8*)qxsrv_h11, sizeof qxsrv_h11 - 1));
}

wired_span qxsrv_native(const qxsrv_conn* c) {
  wired_span native;
  if (c->ws) {
    return c->ws_alpn;
  }
  qxsrv_alpn_native(tlss_alpn(&c->tls), &native);
  return native;
}

static const char* qxsrv_or_empty(const char* s) { return s ? s : ""; }

/* A POST path without a handler serves nothing. */
static const char* qxsrv_post_path(const wired_srvrun_opt* opt) {
  return opt->on_post ? opt->qmux_post_path : 0;
}

/* 1 when http/1.1 is served: a WebSocket or a POST path. */
static int qxsrv_h11_on(const wired_srvrun_opt* opt) {
  return opt->qmux_ws_path || qxsrv_post_path(opt);
}

/* Bytes the composed list adds beyond opt->qmux_alpns: a separator and
 * NUL per appended id. */
static usz qxsrv_alpn_extra(const wired_srvrun_opt* opt) {
  return (opt->qmux_h3 ? sizeof H3QX_ALPN : 0) +
         (qxsrv_h11_on(opt) ? sizeof qxsrv_h11 : 0);
}

int qxsrv_ws_fits(const wired_srvrun_opt* opt) {
  return wired_cstr_len(qxsrv_or_empty(opt->qmux_alpns)) +
             qxsrv_alpn_extra(opt) <
         QXSRV_ALPN_LIST;
}

/* shortcut: moqt-NNqx ids past QXSRV_WS_ALPNS are not offered over
 * WebSocket; raise the cap if wired_moqt_qx_alpns grows past it. */
static usz qxsrv_natives(const char* p, wired_span* out) {
  usz k = 0;
  while (*p) {
    usz n = cstr_tok_len(p);
    if (k < QXSRV_WS_ALPNS) {
      k += (usz)qxsrv_alpn_native(wired_span_of((const u8*)p, n), &out[k]);
    }
    p += n + (p[n] == ' ');
  }
  return k;
}

/* Append tok (when on) to the space-separated list at dst[0..n). */
static usz qxsrv_alpn_append(char* dst, usz n, const char* tok, int on) {
  usz k = wired_cstr_len(tok);
  if (!on) {
    return n;
  }
  if (n) {
    dst[n++] = ' ';
  }
  bytes_memcpy(dst + n, tok, k);
  return n + k;
}

/* qmux_alpns plus h3qx-02 (qmux_h3) and http/1.1 (WebSocket, POST), composed
 * in q->alpn_list (qxsrv_ws_fits bounds it). */
static void qxsrv_alpn_compose(qxsrv* q, const wired_srvrun_opt* opt) {
  const char* list = opt->qmux_alpns;
  usz         n    = 0;
  if (list) {
    n = wired_cstr_len(list);
    bytes_memcpy(q->alpn_list, list, n);
  }
  n = qxsrv_alpn_append(q->alpn_list, n, H3QX_ALPN, opt->qmux_h3);
  n = qxsrv_alpn_append(q->alpn_list, n, qxsrv_h11, qxsrv_h11_on(opt));
  q->alpn_list[n] = 0;
  q->tls.alpns    = q->alpn_list;
  if (!qxsrv_h11_on(opt)) {
    return;
  }
  q->tls.alpn_absent = qxsrv_h11;
  q->ws_n            = qxsrv_natives(qxsrv_or_empty(list), q->ws_alpns);
}

void qxsrv_ws_conf(qxsrv* q, const wired_srvrun_opt* opt) {
  q->tls.alpns   = opt->qmux_alpns;
  q->ws_path     = opt->qmux_ws_path;
  q->post_path   = qxsrv_post_path(opt);
  q->on_post     = opt->on_post;
  q->on_post_ctx = opt->on_post_ctx;
  if (opt->qmux_h3 || qxsrv_h11_on(opt)) {
    qxsrv_alpn_compose(q, opt);
  }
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
