#ifndef APP_HTTP1_WS_WSCONN_IMPL_H
#define APP_HTTP1_WS_WSCONN_IMPL_H

/* Internal to wsconn: shared by wsconn.c (frames, messages) and
 * wsconn_ctl.c (control frames, closing). */

#include "app/http1/ws/wsconn.h"

/* One wsconn_feed call's callback and clock. */
typedef struct {
  int (*on_msg)(void* ctx, wired_span msg);
  void* ctx;
  u64   now_ms;
} wsconn_cb;

/* 7.1.7: fail with code; the Close is written and nothing more read. */
void wsconn_fail(wsconn* w, u16 code);

/* A complete Ping (5.5.2) or Close (5.5.1) frame in w->ctl. */
void wsconn_ping(wsconn* w, const wsconn_cb* cb);
void wsconn_peer_close(wsconn* w, const wsconn_cb* cb);

/* Write the due Pong, then the due Close, as out allows. */
void wsconn_flush(wsconn* w, wired_obuf* out);

#endif
