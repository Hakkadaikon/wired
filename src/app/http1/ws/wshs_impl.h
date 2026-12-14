#ifndef APP_HTTP1_WS_WSHS_IMPL_H
#define APP_HTTP1_WS_WSHS_IMPL_H

/* Internal to the wshs*.c pieces of this directory. Not public API. */

#include "app/http1/ws/wshs.h"

/* Field-line state while reading one request head. */
typedef struct {
  wshs_req*  r;       /* fields found so far */
  wired_span ver;     /* Sec-WebSocket-Version value */
  int        upgrade; /* an Upgrade element was "websocket" */
  int        conn;    /* a Connection element was "upgrade" */
  usz        nfields; /* field lines read */
} wshs_st;

wshs_verdict wshs_field(wshs_st* st, wired_span line);
int          wshs_token_ok(wired_span s);
wired_span   wshs_trim(wired_span s);
int          wshs_list_has(wired_span v, const char* lit);
int          wshs_protos(wshs_req* r, wired_span v);
int          wshs_ext_ok(wired_span v);
usz          wshs_find_str(wired_span s, usz from, usz lim, const char* lit);
usz          wshs_put_all(wired_obuf* out, const wired_span* s, usz k);

#endif
