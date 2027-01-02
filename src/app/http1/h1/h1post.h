#ifndef APP_HTTP1_H1_H1POST_H
#define APP_HTTP1_H1_H1POST_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * One HTTP/1.1 POST, server side (RFC 9112): reading the request head and
 * writing the answer. The body is framed by Content-Length only, and the
 * connection closes after the answer, so the bytes behind the body are
 * never read as another request. */

/** Body cap in bytes (413 above it): Chrome's SDP offer with nine media
 * lines and a data channel is 31 KiB before its ICE candidates, and a signed
 * event under 1 KiB. */
#define H1POST_BODY_MAX 65536
/** Time allowed for the body once the head is complete, before a 408. */
#define H1POST_BODY_TIMEOUT_MS 5000
/** h1post_head: the head is not complete yet. */
#define H1POST_MORE 0
/** h1post_head: a complete head with a usable body length. */
#define H1POST_OK 1
/** Room h1post_put needs beside ctype and origin. */
#define H1POST_ANSWER_MAX 192

/** One POST request as the application sees it; valid during the call.
 *
 * views: target=slot, origin=slot, host=slot, body=slot */
typedef struct {
  wired_span target; /**< request-target: path and query */
  wired_span origin; /**< Origin field value as sent, empty when absent */
  wired_span host;   /**< Host field value */
  wired_span body;   /**< the whole body, H1POST_BODY_MAX at most */
  /** The client's address as the socket names it: IPv6, or IPv4 as
   * ::ffff:a.b.c.d. All zero when unknown. Behind a proxy it is the
   * proxy's, the same for every client, unless wired_srvrun_opt.qmux_proxy
   * names that proxy. */
  u8 addr[16];
} wired_post_req;

/** The application's answer to one POST.
 *
 * @param ctx   opaque context registered alongside this callback
 * @param rq    the request
 * @param out   receives the response body
 * @param ctype may be set to the response's Content-Type (a string that
 *              outlives the call); none is sent when left 0
 * @return the status: 200 or 400 to 599, anything else is sent as 500 */
typedef u16 (*wired_post_fn)(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype);

/** The head of one POST. */
typedef struct {
  wired_post_req rq;     /**< everything but the body */
  usz            head_n; /**< head bytes, the empty line included */
  usz len;    /**< Content-Length; H1POST_BODY_MAX + 1 for any larger one */
  int expect; /**< the client waits for a 100 (RFC 9110 10.1.1) */
} h1post;

/** Read the POST head at the start of head.
 *
 * Refused with 400: a malformed line (bare LF or CR, NUL, obs-fold,
 * whitespace before a colon), no Host, a repeated Host, Origin,
 * Content-Length, Transfer-Encoding or Expect, a Content-Length that is not
 * all digits, and Content-Length beside Transfer-Encoding (RFC 9112 6.3).
 * 411: no Content-Length, so every chunked body. 431: over WSHS_HEAD_MAX or
 * WSHS_FIELDS_MAX.
 *
 * @param head bytes received so far, body bytes behind the head allowed
 *             (borrowed: h's views point into it)
 * @param scan resume offset as in wshs_parse, 0 for a new connection
 * @param h    receives the request; its views are set on H1POST_OK only
 * @return H1POST_MORE, H1POST_OK or the status to answer with */
u16 h1post_head(wired_span head, usz* scan, h1post* h);

/** Append the answer's head (Connection: close), up to and including the
 * empty line; body_n bytes of body follow it.
 *
 * @param out    receives the head
 * @param status status code, 100 to 599
 * @param ctype  Content-Type, 0 for none
 * @param origin sent back as Access-Control-Allow-Origin, empty for none
 * @param body_n Content-Length
 * @return bytes appended, or 0 (out untouched) when it does not fit */
usz h1post_put(
    wired_obuf* out,
    u16         status,
    const char* ctype,
    wired_span  origin,
    usz         body_n);

#endif
