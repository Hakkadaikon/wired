#include "app/http1/h1/h1resp_impl.h"

/* Header field lines (RFC 9112 5): Content-Length and Transfer-Encoding
 * are read, every other field is skipped. */

typedef u8 (*h1resp_field_fn)(h1resp* r, wired_span v);

static int        h1resp_ws_at(wired_span v, usz i);
static wired_span h1resp_trim(wired_span v);
static int        h1resp_alpha(u8 c);
static int        h1resp_tchar(u8 c);
static int        h1resp_name_ok(wired_span n);
static int        h1resp_line_ok(wired_span l, usz colon);
static int        h1resp_dec_all(wired_span v, u64* out);
static int        h1resp_cl_bad(const h1resp* r, wired_span v, u64* x);
static int        h1resp_cl_one(h1resp* r, wired_span v);
static u8         h1resp_cl(h1resp* r, wired_span v);
static int        h1resp_te_bad(const h1resp* r, wired_span v);
static u8         h1resp_te(h1resp* r, wired_span v);
static u8         h1resp_field(h1resp* r, wired_span name, wired_span v);

static const struct {
  const char*     name;
  usz             n;
  h1resp_field_fn fn;
} h1resp_fields[] = {
    {"content-length", 14, h1resp_cl},
    {"transfer-encoding", 17, h1resp_te},
};

static int h1resp_ws_at(wired_span v, usz i) {
  return i < v.n && h1resp_ws(v.p[i]);
}

/* RFC 9112 5: field-value without the OWS around it. */
static wired_span h1resp_trim(wired_span v) {
  while (h1resp_ws_at(v, 0)) {
    v.p++;
    v.n--;
  }
  while (h1resp_ws_at(v, v.n - 1)) {
    v.n--;
  }
  return v;
}

/* RFC 9110 5.6.2: the punctuation a tchar may be. */
static const char h1resp_tpunct[] = "!#$%&'*+-.^_`|~";

static int h1resp_alpha(u8 c) {
  u8 l = ascii_lower(c);
  return l >= 'a' && l <= 'z';
}

static int h1resp_tchar(u8 c) {
  wired_span p =
      wired_span_of((const u8*)h1resp_tpunct, sizeof(h1resp_tpunct) - 1);
  return ascii_dec(c) >= 0 || h1resp_alpha(c) || bytes_find(p, 0, c) < p.n;
}

/* RFC 9110 5.1: field-name = token. That also rejects whitespace before
 * the colon (RFC 9112 5.1) and a line starting with whitespace, which is
 * obs-fold (5.2). shortcut: obs-fold rejected, unfold if a real host sends
 * it. */
static int h1resp_name_ok(wired_span n) {
  int ok = n.n > 0;
  for (usz i = 0; i < n.n; i++) {
    ok &= h1resp_tchar(n.p[i]);
  }
  return ok;
}

static int h1resp_line_ok(wired_span l, usz colon) {
  return colon < l.n && h1resp_name_ok(wired_span_of(l.p, colon));
}

static int h1resp_dec_all(wired_span v, u64* out) {
  usz n = h1resp_num(v, 10, ascii_dec, out);
  return n > 0 && n == v.n;
}

/* RFC 9110 8.6: 1*DIGIT; every value, in one field or another, must be
 * the same (RFC 9112 6.3 rule 5). */
static int h1resp_cl_bad(const h1resp* r, wired_span v, u64* x) {
  return !h1resp_dec_all(v, x) || (r->has_cl && r->cl != *x);
}

static int h1resp_cl_one(h1resp* r, wired_span v) {
  u64 x = 0;
  if (h1resp_cl_bad(r, v, &x)) {
    return 0;
  }
  r->cl     = x;
  r->has_cl = 1;
  return 1;
}

/* The value as a comma-separated list (RFC 9110 5.6.1); an empty
 * element fails. */
static u8 h1resp_cl(h1resp* r, wired_span v) {
  for (usz at = 0; at <= v.n;) {
    usz c = bytes_find(v, at, ',');
    if (!h1resp_cl_one(r, h1resp_trim(wired_span_of(v.p + at, c - at)))) {
      return H1RESP_ST_ERR;
    }
    at = c + 1;
  }
  return H1RESP_ST_HDR;
}

/* Only "chunked" alone: any other coding, or a second field (which
 * combines into a list, RFC 9110 5.3), fails; so does any
 * Transfer-Encoding in an HTTP/1.0 response (RFC 9112 6.1: faulty
 * framing). */
static int h1resp_te_bad(const h1resp* r, wired_span v) {
  return r->has_te || r->http10 ||
         !ascii_dns_eq(v, wired_span_of((const u8*)"chunked", 7));
}

static u8 h1resp_te(h1resp* r, wired_span v) {
  if (h1resp_te_bad(r, v)) {
    return H1RESP_ST_ERR;
  }
  r->has_te = 1;
  return H1RESP_ST_HDR;
}

static u8 h1resp_field(h1resp* r, wired_span name, wired_span v) {
  for (usz i = 0; i < sizeof(h1resp_fields) / sizeof(h1resp_fields[0]); i++) {
    wired_span f =
        wired_span_of((const u8*)h1resp_fields[i].name, h1resp_fields[i].n);
    if (ascii_dns_eq(name, f)) {
      return h1resp_fields[i].fn(r, v);
    }
  }
  return H1RESP_ST_HDR;
}

u8 h1resp_field_line(h1resp* r, wired_span l) {
  usz colon = bytes_find(l, 0, ':');
  if (!h1resp_line_ok(l, colon)) {
    return H1RESP_ST_ERR;
  }
  return h1resp_field(
      r, wired_span_of(l.p, colon),
      h1resp_trim(wired_span_of(l.p + colon + 1, l.n - colon - 1)));
}
