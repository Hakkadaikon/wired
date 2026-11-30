#ifndef APP_HTTP1_H1_H1RESP_H
#define APP_HTTP1_H1_H1RESP_H

/* Incremental HTTP/1.1 response parser for a GET (RFC 9112): status line,
 * header fields, interim 1xx responses skipped, and the body framed by
 * Content-Length, chunked transfer coding or the connection close
 * (RFC 9112 6.3). The body is copied into a caller buffer; a body that
 * does not fit fails. Bytes after a complete response are ignored (the
 * request asked for Connection: close). Field names must be tokens; a
 * folded line (obs-fold, RFC 9112 5.2) fails rather than being unfolded. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* h1resp_take / h1resp_eof results */
#define H1RESP_ERR (-1) /* malformed, unsupported framing or too large */
#define H1RESP_MORE 0   /* the response is not complete yet */
#define H1RESP_DONE 1   /* complete: status, body and len are final */

/* Header block cap (D9): status line, fields and the empty line of the
 * final response and every 1xx before it, plus any trailer lines,
 * together. Real JSON hosts send 0.5-4 KiB of headers; 16 KiB matches
 * common server defaults (nginx large_client_header_buffers 4x8k). Also
 * the size of the line buffer, so one line never outgrows it. */
#define H1RESP_HDR_MAX 16384
/* chunk-size line cap, extensions and CRLF included: real servers send a
 * few hex digits and no extension; without a cap of its own, 1-byte
 * chunks each carrying a 16 KiB extension would make a 64 KiB body cost
 * ~1 GiB of reading. */
#define H1RESP_CHUNK_LINE_MAX 256

/** About 16.4 KiB (the line buffer): keep it in the request's own storage
 * (static or a slot), not on the stack.
 * views: body=caller */
typedef struct {
  wired_mspan body;   /**< caller buffer; body.n is the body cap */
  usz         len;    /**< body bytes written so far */
  u64         cl;     /**< Content-Length value (has_cl) */
  u64         left;   /**< bytes left in the Content-Length body or chunk */
  usz         ln;     /**< bytes in line */
  usz         blk;    /**< header and trailer bytes so far */
  u16         status; /**< last status code seen */
  u8          st;     /**< parser state */
  u8          has_cl; /**< a Content-Length field was seen */
  u8          has_te; /**< Transfer-Encoding: chunked was seen */
  u8          http10; /**< the status line said HTTP/1.0 */
  u8          line[H1RESP_HDR_MAX]; /**< the line being read */
} h1resp;

/* Start a response whose body goes into body (body.n bytes at most). */
void h1resp_init(h1resp* r, wired_mspan body);

/* Feed the next bytes of the stream (any split). Returns H1RESP_MORE,
 * H1RESP_DONE or H1RESP_ERR; once DONE or ERR it stays there. */
int h1resp_take(h1resp* r, wired_span in);

/* The stream ended. close_notify: it ended with the TLS close_notify (a
 * TCP FIN or reset alone is not a clean end, RFC 9112 9.8). Only a body
 * delimited by the close completes here, and only when close_notify.
 * Returns H1RESP_DONE or H1RESP_ERR. */
int h1resp_eof(h1resp* r, int close_notify);

#endif
