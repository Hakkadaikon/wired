#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/lines.h"
#include "common/bytes/util/uri.h"

/* RFC 9110 5.6 tokens and lists, and the RFC 6455 4.3 / 9.1 value
 * grammars built on them. */

/* RFC 9110 5.6.2 tchar */
static int wshs_tchar(u8 c) {
  return (u8)(ascii_lower(c) - 'a') < 26u ||
         bytes_in("0123456789!#$%&'*+-.^_`|~", c);
}

static usz wshs_tchar_run(wired_span s) {
  usz i = 0;
  while (i < s.n && wshs_tchar(s.p[i])) {
    i++;
  }
  return i;
}

int wshs_token_ok(wired_span s) { return s.n > 0 && wshs_tchar_run(s) == s.n; }

/* RFC 9110 5.6.3: OWS stripped from both ends. */
wired_span wshs_trim(wired_span s) {
  usz b = bytes_skip_blank(s, 0), e = s.n;
  while (e > b && ascii_blank(s.p[e - 1])) {
    e--;
  }
  return bytes_sub(s, b, e);
}

/* RFC 9110 5.6.1 lists: the next sep-separated element, OWS trimmed;
 * 0 once past the last one. */
static int wshs_next(wired_span v, usz* off, u8 sep, wired_span* e) {
  usz b = *off;
  if (b > v.n) {
    return 0;
  }
  usz c = bytes_find(v, b, sep);
  *e    = wshs_trim(bytes_sub(v, b, c));
  *off  = c + 1;
  return 1;
}

int wshs_list_has(wired_span v, const char* lit) {
  usz        off = 0;
  int        hit = 0;
  wired_span e;
  while (wshs_next(v, &off, ',', &e)) {
    hit |= ascii_dns_eq(e, wired_span_cstr(lit));
  }
  return hit;
}

/* "qmux-02" or "qmux-02.<anything>": the only offers wshs_pick reads. */
static int wshs_qmux_head(wired_span e, wired_span ver) {
  return e.n >= ver.n && bytes_span_eq(bytes_sub(e, 0, ver.n), ver);
}

static int wshs_qmux_tok(wired_span e) {
  wired_span ver = wired_span_cstr(WSHS_QMUX_VERSION);
  return wshs_qmux_head(e, ver) && (e.n == ver.n || e.p[ver.n] == '.');
}

/* Other tokens are not kept, so they cannot push a supported offer out of
 * the bounded array; more qmux-02 offers than it holds fail the request. */
static int wshs_proto_keep(wshs_req* r, wired_span e) {
  if (!wshs_qmux_tok(e)) {
    return 1;
  }
  if (r->nprotos >= WSHS_PROTO_MAX) {
    return 0;
  }
  r->protos[r->nprotos++] = e;
  return 1;
}

/* RFC 6455 4.3: Sec-WebSocket-Protocol = 1#token; empty elements are
 * skipped (RFC 9110 5.6.1). */
static int wshs_proto_one(wshs_req* r, wired_span e) {
  return e.n == 0 || (wshs_token_ok(e) && wshs_proto_keep(r, e));
}

int wshs_protos(wshs_req* r, wired_span v) {
  usz        off = 0;
  int        ok  = 1;
  wired_span e;
  while (ok && wshs_next(v, &off, ',', &e)) {
    ok = wshs_proto_one(r, e);
  }
  return ok;
}

static int wshs_quoted(wired_span s) {
  return s.n >= 2 && s.p[0] == '"' && s.p[s.n - 1] == '"';
}

/* RFC 6455 9.1: a quoted value must still be a token once unquoted.
 * shortcut: a backslash escape fails the token check; no known extension
 * escapes its parameters. */
static wired_span wshs_unquote(wired_span s) {
  usz q = (usz)wshs_quoted(s);
  return bytes_sub(s, q, s.n - q);
}

/* RFC 6455 9.1: extension-param = token [ "=" (token | quoted-string) ] */
static int wshs_param_ok(wired_span p) {
  usz        eq  = bytes_find(p, 0, '=');
  wired_span val = wshs_trim(bytes_sub(p, eq + (usz)(eq < p.n), p.n));
  return wshs_token_ok(wshs_trim(bytes_sub(p, 0, eq))) &&
         (eq == p.n || wshs_token_ok(wshs_unquote(val)));
}

/* RFC 6455 9.1: extension = extension-token *( ";" extension-param ) */
static int wshs_ext_one(wired_span e) {
  usz        off = 0;
  wired_span seg;
  wshs_next(e, &off, ';', &seg);
  int ok = wshs_token_ok(seg);
  while (ok && wshs_next(e, &off, ';', &seg)) {
    ok = wshs_param_ok(seg);
  }
  return ok;
}

static int wshs_ext_elem(wired_span e) { return e.n == 0 || wshs_ext_one(e); }

int wshs_ext_ok(wired_span v) {
  usz        off = 0;
  int        ok  = 1;
  wired_span e;
  while (ok && wshs_next(v, &off, ',', &e)) {
    ok = wshs_ext_elem(e);
  }
  return ok;
}
