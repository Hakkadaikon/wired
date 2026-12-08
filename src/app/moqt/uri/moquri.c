#include "app/moqt/qraw/moqraw.h"
#include "app/moqt/uri/moquri_impl.h"
#include "common/bytes/util/num.h"

static int (*const moquri_hostfn[2])(moquri_w* w, wired_span host) = {
    moquri_reg, moquri_lit};

static usz moquri_zeros(wired_span port) {
  usz i = 0;
  while (i + 1 < port.n && port.p[i] == '0') {
    i++;
  }
  return i;
}

/* draft-jennings-moq-uri-01 4: 443 when the port is missing or empty. */
static wired_span moquri_port_digits(wired_span port) {
  if (!port.n) {
    return moquri_cs("443");
  }
  return bytes_sub(port, moquri_zeros(port), port.n);
}

static int moquri_elide(int https, wired_span d) {
  return https && bytes_span_eq(d, moquri_cs("443"));
}

static void moquri_port(moquri_w* w, wired_span port, int https) {
  wired_span d = moquri_port_digits(port);
  if (moquri_elide(https, d)) {
    return;
  }
  moquri_put(w, ':');
  moquri_puts(w, d);
}

/* Userinfo is refused: it has no place in a relay's identity. */
static int moquri_auth_ok(wired_span a) {
  return moqraw_authority_ok(a) && bytes_find(a, 0, '@') == a.n;
}

/* host ":" port; https elides ":443". */
static int moquri_authority(moquri_w* w, wired_span a, int https) {
  int lit;
  usz c;
  if (!moquri_auth_ok(a)) {
    return 0;
  }
  lit = a.p[0] == '[';
  c   = bytes_find(a, (usz)lit * bytes_find(a, 0, ']'), ':');
  if (!moquri_hostfn[lit](w, bytes_sub(a, 0, c))) {
    return 0;
  }
  moquri_port(w, bytes_sub(a, (usz)u64_min(c + 1, a.n), a.n), https);
  return 1;
}

static usz moquri_done(const moquri_w* w, int ok) {
  return ok && w->n <= u64_min(w->cap, WIRED_MOQURI_CAP) ? w->n : 0;
}

/* The fragment is dropped, but must still be well-formed. */
static int moquri_frag_ok(wired_span rest, usz f) {
  moquri_w none = {0, 0, 0};
  return bytes_each(
      bytes_sub(rest, (usz)u64_min(f + 1, rest.n), rest.n), moquri_pq_tok,
      &none);
}

/* authority, path-abempty ["?" query], then the fragment check. */
static int moquri_parts(moquri_w* w, wired_span rest, int https) {
  usz        f    = bytes_find(rest, 0, '#');
  wired_span body = bytes_sub(rest, 0, f);
  usz a = (usz)u64_min(bytes_find(body, 0, '/'), bytes_find(body, 0, '?'));
  return moquri_authority(w, bytes_sub(body, 0, a), https) &&
         bytes_each(bytes_sub(body, a, body.n), moquri_pq_tok, w) &&
         moquri_frag_ok(rest, f);
}

static int moquri_scheme_ok(wired_span uri) {
  return uri.n >= 7 && ascii_dns_eq(bytes_sub(uri, 0, 7), moquri_cs("moqt://"));
}

static usz moquri_run(wired_span uri, u8* out, usz cap, int https) {
  static const char* const scheme[2] = {"moqt://", "https://"};
  moquri_w                 w         = {out, 0, cap};
  if (!moquri_scheme_ok(uri)) {
    return 0;
  }
  moquri_puts(&w, moquri_cs(scheme[https]));
  return moquri_done(&w, moquri_parts(&w, bytes_sub(uri, 7, uri.n), https));
}

usz wired_moquri_canon(wired_span uri, u8* out, usz cap) {
  return moquri_run(uri, out, cap, 0);
}

usz wired_moquri_to_https(wired_span uri, u8* out, usz cap) {
  return moquri_run(uri, out, cap, 1);
}

usz wired_moquri_authority_canon(wired_span authority, u8* out, usz cap) {
  moquri_w w = {out, 0, cap};
  return moquri_done(&w, moquri_authority(&w, authority, 0));
}

/* The authority of a canonical URI: after "moqt://", up to "/" or "?". */
static usz moquri_auth_end(wired_span c) {
  return (usz)u64_min(bytes_find(c, 7, '/'), bytes_find(c, 7, '?'));
}

int wired_moquri_authority_set(wired_moquri_authority* a, wired_span uri) {
  u8         b[WIRED_MOQURI_CAP];
  wired_span c = wired_span_of(b, wired_moquri_canon(uri, b, sizeof b));
  a->n         = 0;
  if (!c.n) {
    return 0;
  }
  a->n = wired_moquri_authority_canon(
      bytes_sub(c, 7, moquri_auth_end(c)), a->canon, sizeof a->canon);
  return a->n != 0;
}

int wired_moquri_accept_authority(void* ctx, wired_span authority) {
  const wired_moquri_authority* a = ctx;
  u8                            b[WIRED_MOQURI_AUTHORITY_CAP];
  usz n = wired_moquri_authority_canon(authority, b, sizeof b);
  return n && bytes_span_eq(wired_span_of(b, n), wired_span_of(a->canon, a->n));
}
