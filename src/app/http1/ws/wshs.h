#ifndef APP_HTTP1_WS_WSHS_H
#define APP_HTTP1_WS_WSHS_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RFC 6455 4.2: the server side of the WebSocket opening handshake over
 * HTTP/1.1 -- reading the client's Upgrade request head, the
 * Sec-WebSocket-Accept value, the QMux subprotocol pick
 * (draft-lcurley-qmux-websocket-01 3.1), the Origin normalization the
 * caller's allow list compares against, and the 101 / error responses. */

/** Request head cap in bytes, CRLFCRLF included: browsers send 0.5-2 KiB
 * (cookies on the page's origin dominate); 8 KiB is the common server
 * default (nginx large_client_header_buffers). Over it: 431. */
#define WSHS_HEAD_MAX 8192
/** Field-line cap: a browser handshake carries about 15. Over it: 431. */
#define WSHS_FIELDS_MAX 64
/** Time allowed for the whole request head before a 408. */
#define WSHS_HEAD_TIMEOUT_MS 10000
/** qmux-02 Sec-WebSocket-Protocol offers kept; more than this is a 400.
 * Other tokens are checked for syntax and not kept. */
#define WSHS_PROTO_MAX 16
/** The QMux wire revision this server speaks (draft-ietf-quic-qmux-02). */
#define WSHS_QMUX_VERSION "qmux-02"

/** The fields of a well-formed handshake request.
 *
 * views: target=caller, host=caller, origin=caller, key=caller,
 * ext=caller, protos=caller */
typedef struct {
  wired_span target; /**< request-target of the GET line */
  wired_span host;   /**< Host field value */
  wired_span origin; /**< Origin field value, empty when absent */
  wired_span key;    /**< Sec-WebSocket-Key value (24 base64 chars) */
  wired_span ext;    /**< first Sec-WebSocket-Extensions value */
  wired_span protos[WSHS_PROTO_MAX]; /**< qmux-02 offers, in order */
  usz        nprotos;                /**< entries used in protos */
} wshs_req;

/** Outcome of wshs_parse and the status wshs_put_status answers with. */
typedef enum {
  WSHS_NEED_MORE = 0, /**< no CRLFCRLF yet and under the cap */
  WSHS_OK,            /**< a valid handshake request */
  WSHS_400,           /**< malformed request (RFC 6455 4.2.1) */
  WSHS_403,           /**< Origin not allowed (RFC 6455 4.2.2) */
  WSHS_404,           /**< unknown resource name */
  WSHS_408,           /**< head not complete in WSHS_HEAD_TIMEOUT_MS */
  WSHS_426,           /**< Sec-WebSocket-Version is not 13 (4.4) */
  WSHS_431,           /**< head or field count over its cap */
} wshs_verdict;

/** Read the request head at the start of head (RFC 6455 4.2.1).
 *
 * Call again with the grown head after each WSHS_NEED_MORE; *scan carries
 * where the CRLFCRLF search resumes, so the bytes already searched are not
 * searched again. head must keep its earlier bytes between calls.
 *
 * @param head bytes received so far (borrowed; r's views point into it)
 * @param scan resume offset: 0 for a new connection, then left as set
 * @param r    receives the fields on WSHS_OK
 * @return WSHS_NEED_MORE, WSHS_OK, WSHS_400, WSHS_426 or WSHS_431 */
wshs_verdict wshs_parse(wired_span head, usz* scan, wshs_req* r);

/** Sec-WebSocket-Accept: base64(SHA-1(key + RFC 6455 GUID)) (4.2.2).
 *
 * @param key the request's Sec-WebSocket-Key (24 characters)
 * @param out receives the 28 characters
 * @return 1, or 0 when key is not 24 characters long */
int wshs_accept_key(wired_span key, u8 out[28]);

/** Pick the first offered "qmux-02.<alpn>" whose alpn is registered, or a
 * bare "qmux-02" when exactly one application is registered
 * (draft-lcurley-qmux-websocket-01 3.1). Other QMux versions never match.
 *
 * @param r     a parsed request
 * @param alpns registered native QUIC ALPNs
 * @param n     entries in alpns
 * @param token receives the offered token to echo (a view into the head)
 * @param alpn  receives the matching entry of alpns
 * @return 1 when picked, 0 when nothing offered is supported */
int wshs_pick(
    const wshs_req*   r,
    const wired_span* alpns,
    usz               n,
    wired_span*       token,
    wired_span*       alpn);

/** RFC 6454 6.2: ASCII-lowercase scheme and host, default port (80 for
 * http, 443 for https) dropped, appended to out.
 *
 * @param origin an Origin field value
 * @param out    receives the normalized origin
 * @return 1, or 0 for "null", a value without "://" or no room */
int wshs_origin_norm(wired_span origin, wired_obuf* out);

/** Append the 101 response with one Sec-WebSocket-Protocol and no
 * extensions (RFC 6455 4.2.2 step 5).
 *
 * @param out    receives the response
 * @param accept the Sec-WebSocket-Accept characters
 * @param token  the picked subprotocol
 * @return bytes appended, or 0 (out untouched) when it does not fit */
usz wshs_put_101(wired_obuf* out, const u8 accept[28], wired_span token);

/** Append the error response for v, Connection: close.
 *
 * @param out receives the response
 * @param v   WSHS_400 .. WSHS_431
 * @return bytes appended, or 0 for WSHS_NEED_MORE / WSHS_OK or no room */
usz wshs_put_status(wired_obuf* out, wshs_verdict v);

#endif
