#include "common/bytes/iptext/iptext.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/num.h"
#include "transport/io/socket/pxyhdr/pxyhdr_impl.h"

/* Version 1 (2.1): "PROXY TCP4 <src> <dst> <sport> <dport>" CRLF, one space
 * in front of each field. */

/* The field that starts at *off, up to the next space or the end. */
static wired_span pxyhdr_field(wired_span s, usz* off) {
  usz at  = *off;
  usz end = bytes_find(s, at, ' ');
  *off    = end + 1;
  return bytes_sub(s, at, end);
}

/* 1 to 5 characters; no leading zero, but "0" is a port (2.1). */
static int pxyhdr_port_shape(wired_span s) {
  return s.n - 1 < 5 && (s.n == 1 || s.p[0] != '0');
}

static int pxyhdr_port(wired_span s, u16* out) {
  u64 v = pxyhdr_port_shape(s) ? 0 : 1000000;
  for (usz i = 0; i < u64_min(s.n, 5); i++) {
    v = v * 10 + (u32)ascii_dec(s.p[i]); /* -1 is a large number */
  }
  *out = (u16)v;
  return v <= 0xffff;
}

static int pxyhdr_ip4(wired_span s, pxyhdr_addr* out) {
  u8  ip[IPTEXT_V4_LEN] = {0};
  int ok                = iptext_v4_parse(s, ip);
  pxyhdr_map4(out, ip);
  return ok;
}

static int pxyhdr_ip6(wired_span s, pxyhdr_addr* out) {
  return iptext_v6_parse(s, out->ip);
}

/* The four fields behind the protocol, both addresses of its family; the
 * destination is checked and dropped. */
static int pxyhdr_fields(
    wired_span s, int (*ip)(wired_span, pxyhdr_addr*), pxyhdr_addr* out) {
  pxyhdr_addr dst;
  usz         off = 0;
  int         ok  = ip(pxyhdr_field(s, &off), out);
  ok &= ip(pxyhdr_field(s, &off), &dst);
  ok &= pxyhdr_port(pxyhdr_field(s, &off), &out->port);
  ok &= pxyhdr_port(pxyhdr_field(s, &off), &dst.port);
  return ok && off == s.n + 1 ? PXYHDR_TCP : PXYHDR_BAD;
}

/* 2.1: whatever is behind UNKNOWN is ignored. */
static int pxyhdr_own(wired_span s, pxyhdr_addr* out) {
  (void)s, (void)out;
  return PXYHDR_OWN;
}

static int pxyhdr_tcp4(wired_span s, pxyhdr_addr* out) {
  return pxyhdr_fields(s, pxyhdr_ip4, out);
}

static int pxyhdr_tcp6(wired_span s, pxyhdr_addr* out) {
  return pxyhdr_fields(s, pxyhdr_ip6, out);
}

static const struct {
  const char* name;
  int (*read)(wired_span s, pxyhdr_addr* out);
} pxyhdr_protos[] = {
    {"TCP4", pxyhdr_tcp4}, {"TCP6", pxyhdr_tcp6}, {"UNKNOWN", pxyhdr_own}};

int pxyhdr_v1(wired_span b, pxyhdr_addr* out) {
  wired_span s     = bytes_sub(b, 0, b.n - 2);
  usz        off   = 6; /* "PROXY " */
  wired_span proto = pxyhdr_field(s, &off);
  for (usz i = 0; i < sizeof pxyhdr_protos / sizeof pxyhdr_protos[0]; i++) {
    if (wired_span_eq_cstr(proto, pxyhdr_protos[i].name)) {
      return pxyhdr_protos[i].read(bytes_sub(s, u64_min(off, s.n), s.n), out);
    }
  }
  return PXYHDR_BAD;
}
