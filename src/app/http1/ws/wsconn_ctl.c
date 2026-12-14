#include "app/http1/ws/wsconn_impl.h"
#include "common/bytes/text/utf8.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* RFC 6455 5.5 control frames and 7 closing: Ping/Pong, the peer's Close,
 * the failure Close and what is due to be written. */

/* 7.1.7: the Close carries code; nothing more is processed. */
void wsconn_fail(wsconn* w, u16 code) {
  w->fail     = code;
  w->closed   = 1;
  w->echo     = code;
  w->echo_due = 1;
}

/* 5.5.2/5.5.3: a Pong echoes the latest Ping; past WSCONN_PING_PER_10S
 * in 10 s the connection fails with 1008
 * (draft-lcurley-qmux-websocket-01 7). After our Close none is answered
 * (5.5.1). */
void wsconn_ping(wsconn* w, const wsconn_cb* cb) {
  if (w->closed) {
    return;
  }
  if (!qxmon_ping(&w->mon, cb->now_ms)) {
    wsconn_fail(w, 1008);
    return;
  }
  bytes_memcpy(w->pong_b, w->ctl, (usz)w->h.len);
  w->pong_n = (u8)w->h.len;
  w->pong   = 1;
}

/* 5.5.1/7.4: a status code from 7.4.1/7.4.2 (else 1002), then a UTF-8
 * reason (8.1: else 1007). */
static u16 wsconn_close_body(const u8* p, usz n) {
  if (!wsfr_close_code_ok(be_get_be16(p))) {
    return 1002;
  }
  return utf8_valid(wired_span_of(p + 2, n - 2)) ? 0 : 1007;
}

static u16 wsconn_close_bad(const u8* p, usz n) {
  if (n == 0) {
    return 0;
  }
  return n == 1 ? 1002 : wsconn_close_body(p, n);
}

/* 5.5.1: the peer's Close is answered with its code (an empty one with
 * an empty body). */
static void wsconn_answer(wsconn* w) {
  u16 bad = wsconn_close_bad(w->ctl, (usz)w->h.len);
  if (bad) {
    wsconn_fail(w, bad);
    return;
  }
  w->closed   = 1;
  w->echo_due = 1;
  w->echo     = w->h.len ? be_get_be16(w->ctl) : 0;
}

/* After our Close, the peer's completes the closing handshake (7.1.1). */
void wsconn_peer_close(wsconn* w, const wsconn_cb* cb) {
  (void)cb;
  w->peer = 1;
  if (!w->closed) {
    wsconn_answer(w);
  }
}

/* The Close waits for a due Pong: nothing follows a Close (5.5.1). */
static int wsconn_echo_now(const wsconn* w) { return w->echo_due && !w->pong; }

/* What is due goes out, the Pong before the Close; what does not fit
 * waits for the next call. */
void wsconn_flush(wsconn* w, wired_obuf* out) {
  if (w->pong) {
    w->pong = !wsfr_put(out, WSFR_OP_PONG, wired_span_of(w->pong_b, w->pong_n));
  }
  if (wsconn_echo_now(w)) {
    w->echo_due = !wsfr_put_close(out, w->echo);
  }
}

usz wsconn_close(wsconn* w, u16 code, wired_obuf* out) {
  usz n;
  if (w->closed) {
    return 0;
  }
  n         = wsfr_put_close(out, code);
  w->closed = n != 0;
  w->pong &= !w->closed; /* a Pong after our Close would break 5.5.1 */
  return n;
}
