#include "app/http1/h1/h1req.h"

#include "common/bytes/util/bytes.h"

/* RFC 9112 3: request-line "GET SP request-target SP HTTP/1.1 CRLF"; Host
 * is required (RFC 9112 3.2), User-Agent is a SHOULD (RFC 9110 10.1.5),
 * Connection: close asks the server to end the response with the
 * connection (RFC 9112 9.6). */
static const char h1req_head[] = "GET ";
static const char h1req_ver[]  = " HTTP/1.1\r\nHost: ";
static const char h1req_tail[] =
    "\r\nUser-Agent: wired\r\nAccept: application/json\r\n"
    "Connection: close\r\n\r\n";

static wired_span h1req_lit(const char* s, usz n) {
  return wired_span_of((const u8*)s, n);
}

/* 0x21..0x7e: no CR/LF (a second request), no SP (the target's end). */
static int h1req_octet_ok(u8 c) { return (u8)(c - 0x21) < 0x5e; }

static int h1req_text_ok(wired_span s) {
  int ok = 1;
  for (usz i = 0; i < s.n; i++) {
    ok &= h1req_octet_ok(s.p[i]);
  }
  return ok;
}

/* RFC 9112 3.2.1: origin-form starts with '/'; the host is not empty. */
static int h1req_shape_ok(wired_span host, wired_span path) {
  return host.n > 0 && path.n > 0 && path.p[0] == '/';
}

static int h1req_in_ok(wired_span host, wired_span path) {
  return h1req_shape_ok(host, path) & h1req_text_ok(host) & h1req_text_ok(path);
}

usz h1req_build_get(wired_mspan out, wired_span host, wired_span path) {
  usz off = 0;
  int ok  = h1req_in_ok(host, path);
  ok &= bytes_put(out, &off, h1req_lit(h1req_head, sizeof(h1req_head) - 1));
  ok &= bytes_put(out, &off, path);
  ok &= bytes_put(out, &off, h1req_lit(h1req_ver, sizeof(h1req_ver) - 1));
  ok &= bytes_put(out, &off, host);
  ok &= bytes_put(out, &off, h1req_lit(h1req_tail, sizeof(h1req_tail) - 1));
  return ok ? off : 0;
}
