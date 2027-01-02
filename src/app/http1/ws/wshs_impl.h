#ifndef APP_HTTP1_WS_WSHS_IMPL_H
#define APP_HTTP1_WS_WSHS_IMPL_H

/* Internal to the wshs*.c pieces of this directory and to the POST head
 * parser (app/http1/h1/h1post.c). Not public API. */

#include "app/http1/ws/wshs.h"

/* Field-line state while reading one request head. */
typedef struct {
  wshs_req*  r;       /* fields found so far */
  wired_span ver;     /* Sec-WebSocket-Version value */
  int        upgrade; /* an Upgrade element was "websocket" */
  int        conn;    /* a Connection element was "upgrade" */
  usz        nfields; /* field lines read */
} wshs_st;

/* The next CRLF-terminated line of hd, CRLF stripped; 0 for a bare LF, a
 * bare CR or a NUL. */
int wshs_line(wired_span hd, usz* off, wired_span* l);

/* "method SP request-target SP HTTP-version"; *target is the path and
 * query. */
int wshs_reqline(wired_span l, const char* method, wired_span* target);

/* Where the head's CRLFCRLF starts; scan as in wshs_parse. Returns
 * WSHS_OK, WSHS_NEED_MORE or WSHS_431. */
wshs_verdict wshs_head_end(wired_span head, usz* scan, usz* end);

/* One field line into its name and trimmed value; 0 when the name is not
 * a token (so for obs-fold and whitespace before the colon too). */
int wshs_split(wired_span line, wired_span* name, wired_span* v);

wshs_verdict wshs_field(wshs_st* st, wired_span line);
int          wshs_token_ok(wired_span s);
wired_span   wshs_trim(wired_span s);
int          wshs_list_has(wired_span v, const char* lit);
int          wshs_protos(wshs_req* r, wired_span v);
int          wshs_ext_ok(wired_span v);
usz          wshs_find_str(wired_span s, usz from, usz lim, const char* lit);
usz          wshs_put_all(wired_obuf* out, const wired_span* s, usz k);

#endif
