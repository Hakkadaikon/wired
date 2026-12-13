#include "app/http1/h1/h1req.h"
#include "app/https/client/https_impl.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/clock/clock.h"
#include "transport/io/socket/tcp/tcpc.h"

/* tlsc copies the host checked by ssrf_host_ok */
_Static_assert(TLSC_HOST_MAX >= SSRF_HOST_MAX, "tlsc host buffer");

/* the GET's plaintext: path (<= 512), host (<= 253) and 89 fixed bytes,
 * so h1req_build_get always fits (it fails only on room) */
#define HTTPS_REQ_MAX 1024

/* tx only grows: everything one request sends fits WIRED_HTTPS_TX_CAP. */
wired_obuf https_tx_room(wired_https_req* r) {
  return obuf_of(r->tx + r->tx_n, sizeof(r->tx) - r->tx_n);
}

int https_tls_started(wired_https_req* r, int ok, const wired_obuf* tx) {
  if (!ok) {
    return https_fail(r, WIRED_HTTPS_E_TLS);
  }
  r->tx_n += tx->len;
  r->stage = HTTPS_ST_TLS;
  return WIRED_HTTPS_PENDING;
}

int https_tls_begin(wired_https_req* r) {
  tlsc_cfg cfg = {
      r->trust, wired_span_of(r->host, r->host_n), clock_ymdhms(),
      wired_span_of(0, 0)};
  wired_obuf tx = https_tx_room(r);
  return https_tls_started(r, tlsc_start(&r->tls, &cfg, &tx), &tx);
}

/* ---- TLS, HTTP: send what is queued, read through tlsc into h1resp ---- */

/* One send attempt of the queued bytes; a partial send leaves the rest
 * queued. A send error is left to the receive that follows: a reset or
 * closed socket reads as an error or EOF there. */
void https_flush(wired_https_req* r) {
  wired_span rest = wired_span_of(r->tx + r->tx_off, r->tx_n - r->tx_off);
  i64        n    = rest.n ? tcpc_send(r->fd, rest) : 0;
  r->tx_off += n > 0 ? (usz)n : 0;
}

/* The handshake just finished: queue the GET (D9). */
static int https_send_get(wired_https_req* r) {
  u8  req[HTTPS_REQ_MAX];
  usz n = h1req_build_get(
      wired_mspan_of(req, sizeof(req)), wired_span_of(r->host, r->host_n),
      wired_span_of(r->path, r->path_n));
  wired_obuf tx = https_tx_room(r);
  if (!tlsc_seal(&r->tls, wired_span_of(req, n), &tx)) {
    return https_fail(r, WIRED_HTTPS_E_TLS);
  }
  r->tx_n += tx.len;
  r->stage = HTTPS_ST_HTTP;
  return WIRED_HTTPS_PENDING;
}

static int https_open_now(const wired_https_req* r, int st) {
  return st == TLSC_OPEN && r->stage == HTTPS_ST_TLS;
}

static int https_more(wired_https_req* r, int st) {
  if (https_open_now(r, st)) {
    return https_send_get(r);
  }
  return WIRED_HTTPS_PENDING;
}

/* shortcut: h1resp reports no reason, so a failure with the body buffer
 * exactly full is read as TOO_LARGE (a framing error on the last byte that
 * fits is logged as TOO_LARGE too); both mean fail. */
static int https_http_err(wired_https_req* r, int st) {
  (void)st;
  return https_fail(
      r, r->resp.len == r->resp.body.n ? WIRED_HTTPS_E_TOO_LARGE
                                       : WIRED_HTTPS_E_HTTP);
}

int https_done(wired_https_req* r, int st) {
  (void)st;
  r->status = r->resp.status;
  if (!https_status_ok(r->status)) {
    return https_fail(r, WIRED_HTTPS_E_STATUS);
  }
  r->body = wired_span_of(r->resp.body.p, r->resp.len);
  return https_end(r, WIRED_HTTPS_DONE, WIRED_HTTPS_E_NONE);
}

/* indexed by the h1resp result + 1 */
static int (*const https_on_h1[3])(wired_https_req* r, int st) = {
    https_http_err, https_more, https_done};

/* RFC 9112 9.8: the TLS close_notify ends a close-delimited body. */
static int https_closed_more(int st, int h) {
  return st == TLSC_CLOSED && h == H1RESP_MORE;
}

static int https_app(wired_https_req* r, usz n, int st) {
  int h = h1resp_take(&r->resp, wired_span_of(r->app, n));
  if (https_closed_more(st, h)) {
    h = h1resp_eof(&r->resp, 1);
  }
  return https_on_h1[h + 1](r, st);
}

static u8 https_tls_err(int st) {
  return st == TLSC_ERR_CERT ? WIRED_HTTPS_E_CERT : WIRED_HTTPS_E_TLS;
}

static int https_take(wired_https_req* r, usz n) {
  wired_obuf tx  = https_tx_room(r);
  wired_obuf app = obuf_of(r->app, sizeof(r->app));
  int        st  = tlsc_take(&r->tls, n, &tx, &app);
  r->tx_n += tx.len;
  if (st < 0) {
    return https_fail(r, https_tls_err(st));
  }
  return https_app(r, app.len, st);
}

/* One receive attempt; a FIN or reset before the end is a failure (a
 * close-delimited body needs close_notify). */
static int https_pump(wired_https_req* r) {
  i64 n = tcpc_recv(r->fd, tlsc_room(&r->tls));
  if (n == -WIRED_EAGAIN) {
    return WIRED_HTTPS_PENDING;
  }
  if (n <= 0) {
    return https_fail(r, WIRED_HTTPS_E_CONNECT);
  }
  return https_take(r, (usz)n);
}

int https_st_io(wired_https_req* r, u64 now_ms) {
  (void)now_ms;
  https_flush(r);
  return https_pump(r);
}
