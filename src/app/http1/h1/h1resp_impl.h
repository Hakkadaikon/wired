#ifndef APP_HTTP1_H1_H1RESP_IMPL_H
#define APP_HTTP1_H1_H1RESP_IMPL_H

/* Internal to the h1resp*.c pieces of this directory. */

#include "app/http1/h1/h1resp.h"
#include "common/bytes/util/bytes.h"

/* h1resp.st. The first six read CRLF-terminated lines into line; the
 * next three take body bytes; the last two are final. */
#define H1RESP_ST_STATUS 0     /* status line */
#define H1RESP_ST_HDR 1        /* header fields of the final response */
#define H1RESP_ST_SKIP1XX 2    /* header fields of a 1xx, skipped */
#define H1RESP_ST_CHUNK_SIZE 3 /* chunk-size [chunk-ext] */
#define H1RESP_ST_CHUNK_CRLF 4 /* the CRLF after chunk-data */
#define H1RESP_ST_TRAILER 5    /* trailer fields, skipped */
#define H1RESP_ST_BODY_CL 6    /* Content-Length body */
#define H1RESP_ST_BODY_CLOSE 7 /* body delimited by the close */
#define H1RESP_ST_CHUNK_DATA 8 /* chunk-data */
#define H1RESP_ST_DONE 9
#define H1RESP_ST_ERR 10
#define H1RESP_ST_N 11

/* Line handlers: line is one line without its CRLF; each returns the
 * next state. h1resp_head.c: */
u8 h1resp_on_status(h1resp* r, wired_span line);
u8 h1resp_on_hdr(h1resp* r, wired_span line);
u8 h1resp_on_skip1xx(h1resp* r, wired_span line);
/* h1resp_field.c: one "name: value" line of the final response's header
 * section (not empty). */
u8 h1resp_field_line(h1resp* r, wired_span line);
/* h1resp_chunk.c: */
u8 h1resp_on_chunk_size(h1resp* r, wired_span line);
u8 h1resp_on_chunk_crlf(h1resp* r, wired_span line);
u8 h1resp_on_trailer(h1resp* r, wired_span line);

/* The leading digits of s (dig: ascii_dec or ascii_hex, in base) into
 * *out. Returns how many digits were read, 0 when none or the value
 * passes 2^64-1. */
usz h1resp_num(wired_span s, u64 base, int (*dig)(u8), u64* out);

/* RFC 9110 5.6.3: SP or HTAB (OWS, BWS). */
static inline int h1resp_ws(u8 c) { return c == ' ' || c == '\t'; }

#endif
