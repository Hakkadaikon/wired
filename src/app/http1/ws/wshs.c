#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/lines.h"
#include "common/bytes/util/num.h"
#include "crypto/pki/encoding/pem/pem.h"

/* RFC 6455 4.2.1: the request line, the field lines (wshs_field.c) and the
 * checks that need them all. */

usz wshs_find_str(wired_span s, usz from, usz lim, const char* lit) {
  wired_span l = wired_span_cstr(lit);
  for (usz i = from; i + l.n <= lim; i++) {
    if (bytes_span_eq(bytes_sub(s, i, i + l.n), l)) {
      return i;
    }
  }
  return lim;
}

/* No CR (RFC 9112 2.2: a bare CR is invalid) and no NUL (RFC 9110 5.5). */
static int wshs_clean(wired_span l) {
  return bytes_find(l, 0, '\r') == l.n && bytes_find(l, 0, 0) == l.n;
}

/* The next CRLF-terminated line, CRLF stripped; 0 for a bare LF. */
static int wshs_line(wired_span hd, usz* off, wired_span* l) {
  wired_span s = bytes_next_line(hd, off);
  *l           = bytes_sub(s, 0, s.n - (usz)(s.n > 0));
  return s.n > 0 && s.p[s.n - 1] == '\r' && wshs_clean(*l);
}

static int wshs_vchar(u8 c) { return (u8)(c - 0x21) < 0x5e; }

/* RFC 9112 2.3: "HTTP/1.1" or a higher HTTP/1 minor version. */
static int wshs_version_ok(wired_span v) {
  return v.n == 8 &&
         bytes_span_eq(bytes_sub(v, 0, 7), wired_span_cstr("HTTP/1.")) &&
         (u8)(v.p[7] - '1') < 9;
}

static usz wshs_vchar_run(wired_span t) {
  usz i = 0;
  while (i < t.n && wshs_vchar(t.p[i])) {
    i++;
  }
  return i;
}

static int wshs_prefix_ieq(wired_span t, const char* lit) {
  wired_span l = wired_span_cstr(lit);
  return t.n >= l.n && ascii_dns_eq(bytes_sub(t, 0, l.n), l);
}

/* The /resource name/ of a target (RFC 6455 4.2.1 item 1, 3): the target
 * itself, or the path and query of an absolute http/https URI.
 * shortcut: the authority of an absolute URI is not checked against Host;
 * browsers send origin-form, absolute-form is a proxy's. */
static wired_span wshs_resource(wired_span t) {
  usz s = 7 * (usz)wshs_prefix_ieq(t, "http://") +
          8 * (usz)wshs_prefix_ieq(t, "https://");
  return bytes_sub(t, bytes_find(t, s, '/') * (usz)(s > 0), t.n);
}

static int wshs_slash(wired_span t) { return t.n > 0 && t.p[0] == '/'; }

/* Visible ASCII throughout, and a resource name that starts with '/':
 * "*" (asterisk-form), authority-form and other schemes fail. */
static int wshs_target_ok(wired_span raw, wired_span* target) {
  *target = wshs_resource(raw);
  return raw.n > 0 && wshs_vchar_run(raw) == raw.n && wshs_slash(*target);
}

/* RFC 6455 4.2.1 item 1: "GET" SP request-target SP HTTP-version. */
static int wshs_reqline(wshs_req* r, wired_span l) {
  usz s1 = bytes_find(l, 0, ' ');
  usz t  = s1 + (usz)(s1 < l.n);
  usz s2 = bytes_find(l, t, ' ');
  return bytes_span_eq(bytes_sub(l, 0, s1), wired_span_cstr("GET")) &&
         wshs_target_ok(bytes_sub(l, t, s2), &r->target) &&
         wshs_version_ok(bytes_sub(l, s2 + (usz)(s2 < l.n), l.n));
}

/* RFC 6455 4.2.1 item 5 (base64, 16 bytes decoded). The re-encode must
 * give the key back, which rejects non-zero pad bits (RFC 4648 3.5). */
static int wshs_key_raw(wired_span key, wired_obuf* d) {
  return key.n == 24 && pem_b64_decode(key, d) && d->len == 16;
}

static int wshs_key_ok(wired_span key) {
  u8         raw[18], txt[24];
  wired_obuf d = obuf_of(raw, sizeof raw), e = obuf_of(txt, sizeof txt);
  return wshs_key_raw(key, &d) && pem_b64_encode(wired_span_of(raw, 16), &e) &&
         bytes_span_eq(key, wired_span_of(txt, 24));
}

/* RFC 6455 4.2.1 items 2-6: Host, Upgrade, Connection, key, version. */
static int wshs_has(const wshs_st* st) {
  return (st->r->host.p != 0) & st->upgrade & st->conn & (st->ver.p != 0);
}

static int wshs_must(const wshs_st* st) {
  return wshs_has(st) && wshs_key_ok(st->r->key);
}

static wshs_verdict wshs_final(const wshs_st* st) {
  if (!wshs_must(st)) {
    return WSHS_400;
  }
  /* RFC 6455 4.4: any version other than 13 gets 426 */
  return bytes_span_eq(st->ver, wired_span_cstr("13")) ? WSHS_OK : WSHS_426;
}

static int wshs_first(wired_span hd, usz* off, wshs_req* r) {
  wired_span l;
  return wshs_line(hd, off, &l) && wshs_reqline(r, l);
}

static wshs_verdict wshs_field_line(wshs_st* st, wired_span hd, usz* off) {
  wired_span l;
  if (!wshs_line(hd, off, &l)) {
    return WSHS_400;
  }
  return wshs_field(st, l);
}

static wshs_verdict wshs_fields(wshs_st* st, wired_span hd, usz* off) {
  wshs_verdict v = WSHS_OK;
  while (v == WSHS_OK && *off < hd.n) {
    v = wshs_field_line(st, hd, off);
  }
  return v;
}

/* hd: the head up to and including the last field line's CRLF. */
static wshs_verdict wshs_head(wired_span hd, wshs_req* r) {
  wshs_st st  = {r, {0, 0}, 0, 0, 0};
  usz     off = 0;
  bytes_memset(r, 0, sizeof *r);
  if (!wshs_first(hd, &off, r)) {
    return WSHS_400;
  }
  wshs_verdict v = wshs_fields(&st, hd, &off);
  return v == WSHS_OK ? wshs_final(&st) : v;
}

/* Searched bytes are not searched again: a CRLFCRLF that ends in a later
 * call starts at most 3 bytes before the current end. */
wshs_verdict wshs_parse(wired_span head, usz* scan, wshs_req* r) {
  usz lim = (usz)u64_min(head.n, WSHS_HEAD_MAX);
  usz end = wshs_find_str(head, (usz)u64_min(*scan, lim), lim, "\r\n\r\n");
  if (end < lim) {
    return wshs_head(bytes_sub(head, 0, end + 2), r);
  }
  *scan = lim - (usz)u64_min(lim, 3);
  return head.n >= WSHS_HEAD_MAX ? WSHS_431 : WSHS_NEED_MORE;
}
