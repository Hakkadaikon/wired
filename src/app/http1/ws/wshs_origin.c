#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"

/* RFC 6455 4.2.2 step 4 /origin/: serialized (RFC 6454 6.2) and
 * lowercased, so the caller's allow list compares bytewise. */

static int wshs_port_stop(u8 c) { return c == ':' || c == ']'; }

/* Index just past the last ':' or ']' of h, or 0 when neither occurs. */
static usz wshs_back(wired_span h) {
  usz i = h.n;
  while (i > 0 && !wshs_port_stop(h.p[i - 1])) {
    i--;
  }
  return i;
}

static int wshs_colon_at(wired_span h, usz i) {
  return i > 0 && h.p[i - 1] == ':';
}

/* Start of ":port" in host[:port]; a ':' inside "[v6]" is not a port. */
static usz wshs_port_at(wired_span h) {
  usz i = wshs_back(h);
  return wshs_colon_at(h, i) ? i - 1 : h.n;
}

/* RFC 6454 4 step 6: the scheme's default port is omitted. */
static int wshs_default_port(wired_span scheme, wired_span port) {
  static const char* const dflt[2][2] = {{"http", ":80"}, {"https", ":443"}};
  int                      hit        = 0;
  for (usz i = 0; i < 2; i++) {
    hit |= ascii_dns_eq(scheme, wired_span_cstr(dflt[i][0])) &
           bytes_span_eq(port, wired_span_cstr(dflt[i][1]));
  }
  return hit;
}

static void wshs_lower(wired_obuf* out, usz at) {
  for (usz i = at; i < out->len; i++) {
    out->p[i] = ascii_lower(out->p[i]);
  }
}

/* RFC 6454 6.2: scheme "://" host [ ":" port ]; no path, so no '/'. */
static int wshs_host_ok(wired_span scheme, wired_span host) {
  return scheme.n > 0 && host.n > 0 && bytes_find(host, 0, '/') == host.n;
}

static usz wshs_digit_run(wired_span s, usz i) {
  while (i < s.n && ascii_dec(s.p[i]) >= 0) {
    i++;
  }
  return i;
}

/* port includes its ':'; a ':' with no digits is not a port. */
static int wshs_port_ok(wired_span port) {
  return port.n == 0 || (port.n > 1 && wshs_digit_run(port, 1) == port.n);
}

static int wshs_origin_ok(wired_span scheme, wired_span host, wired_span port) {
  return wshs_host_ok(scheme, host) && wshs_port_ok(port);
}

static int wshs_origin_put(
    wired_span scheme, wired_span rest, wired_obuf* out) {
  usz        p       = wshs_port_at(rest);
  usz        at      = out->len;
  wired_span part[4] = {
      scheme, wired_span_cstr("://"), bytes_sub(rest, 0, p),
      bytes_sub(rest, p, rest.n)};
  if (!wshs_origin_ok(scheme, part[2], part[3])) {
    return 0;
  }
  part[3].n *= (usz)!wshs_default_port(scheme, part[3]);
  if (!wshs_put_all(out, part, 4)) {
    return 0;
  }
  wshs_lower(out, at);
  return 1;
}

int wshs_origin_norm(wired_span origin, wired_obuf* out) {
  usz s = wshs_find_str(origin, 0, origin.n, "://");
  if (s == origin.n) {
    return 0; /* "null" (RFC 6454 7.3) or not an origin */
  }
  return wshs_origin_put(
      bytes_sub(origin, 0, s), bytes_sub(origin, s + 3, origin.n), out);
}
