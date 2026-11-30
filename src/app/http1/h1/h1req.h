#ifndef APP_HTTP1_H1_H1REQ_H
#define APP_HTTP1_H1_H1REQ_H

/* HTTP/1.1 GET request (RFC 9112 3, RFC 9110 7.2/12.5.1/7.6.1). */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* Write "GET <path> HTTP/1.1", Host, User-Agent: wired, Accept:
 * application/json and Connection: close, then the empty line, into out.
 * host and path are checked again here (ssrf_url_ok is the policy): every
 * octet 0x21..0x7e, host not empty, path starting with '/'. Returns the
 * request length, or 0 when the input fails that or does not fit out. */
usz h1req_build_get(wired_mspan out, wired_span host, wired_span path);

#endif
