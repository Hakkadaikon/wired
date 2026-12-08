#include "app/moqt/uri/moquri_impl.h"
#include "common/bytes/iptext/iptext.h"

/* RFC 1034 3.1 / RFC 3986 3.2.2: a host name is at most 255 octets. */
#define MOQURI_HOST_MAX 255

static int moquri_in(const char* set, u8 c) {
  wired_span s = moquri_cs(set);
  return bytes_find(s, 0, c) < s.n;
}

/* RFC 3986 2.3 unreserved. */
static int moquri_unres(u8 c) {
  return (u8)(ascii_lower(c) - 'a') < 26u || moquri_in("0123456789-._~", c);
}

static int moquri_pct_ok(wired_span s, usz i) {
  return i + 2 < s.n && ascii_hex(s.p[i + 1]) >= 0 &&
         ascii_hex(s.p[i + 2]) >= 0;
}

static u8 moquri_pct_val(wired_span s, usz i) {
  return (u8)(ascii_hex(s.p[i + 1]) * 16 + ascii_hex(s.p[i + 2]));
}

static u8 moquri_same(u8 c) { return c; }

/* RFC 3986 6.2.2.1-2: an unreserved octet decodes (then fold), any other
 * keeps its encoding with uppercase hex. The caller checked pct_ok. */
static usz moquri_pct_out(moquri_w* w, u8 v, u8 (*fold)(u8)) {
  static const char hex[] = "0123456789ABCDEF";
  if (moquri_unres(v)) {
    moquri_put(w, fold(v));
    return 3;
  }
  moquri_put(w, '%');
  moquri_put(w, (u8)hex[v >> 4]);
  moquri_put(w, (u8)hex[v & 15]);
  return 3;
}

static usz moquri_pq_pct(moquri_w* w, wired_span s, usz i) {
  if (!moquri_pct_ok(s, i)) {
    return 0;
  }
  return moquri_pct_out(w, moquri_pct_val(s, i), moquri_same);
}

/* RFC 3986 3.3/3.4/3.5: pchar / "/" / "?" for path, query and fragment. */
usz moquri_pq_tok(moquri_w* w, wired_span s, usz i) {
  if (s.p[i] == '%') {
    return moquri_pq_pct(w, s, i);
  }
  moquri_put(w, s.p[i]);
  return moquri_unres(s.p[i]) || moquri_in("!$&'()*+,;=:@/?", s.p[i]);
}

/* A host octet that is a control, a space, DEL or non-ASCII: IDN is not
 * converted, so it has no canonical form. */
static int moquri_host_pct_ok(wired_span s, usz i) {
  return moquri_pct_ok(s, i) && (u8)(moquri_pct_val(s, i) - 0x21) < 0x5Eu;
}

/* reg-name octet; the raw class was checked by moqraw_authority_ok. */
static usz moquri_host_tok(moquri_w* w, wired_span s, usz i) {
  if (s.p[i] != '%') {
    moquri_put(w, ascii_lower(s.p[i]));
    return 1;
  }
  return moquri_host_pct_ok(s, i)
             ? moquri_pct_out(w, moquri_pct_val(s, i), ascii_lower)
             : 0;
}

int moquri_each(moquri_w* w, wired_span s, moquri_tok tok) {
  usz i = 0;
  usz k = 1;
  while (i < s.n && k) {
    k = tok(w, s, i);
    i += k;
  }
  return i >= s.n;
}

static int moquri_dot_end(const moquri_w* h) {
  return h->n - 1 < h->cap && h->p[h->n - 1] == '.';
}

static int moquri_host_fit(const moquri_w* h) {
  return h->n - 1 < MOQURI_HOST_MAX && h->p[h->n - 1] != '.';
}

/* reg-name: lowercased, one trailing "." dropped, 1..255 octets. */
int moquri_reg(moquri_w* w, wired_span host) {
  u8       b[MOQURI_HOST_MAX + 1];
  moquri_w h = {b, 0, sizeof b};
  if (!moquri_each(&h, host, moquri_host_tok)) {
    return 0;
  }
  h.n -= (usz)moquri_dot_end(&h);
  if (!moquri_host_fit(&h)) {
    return 0;
  }
  moquri_puts(w, wired_span_of(b, h.n));
  return 1;
}

/* "[" IPv6address "]" lowercased, not compressed; IPvFuture and zone ids
 * fail the IPv6 parse. */
int moquri_lit(moquri_w* w, wired_span host) {
  u8 a[IPTEXT_V6_LEN];
  for (usz i = 0; i < host.n; i++) {
    moquri_put(w, ascii_lower(host.p[i]));
  }
  return iptext_v6_parse(moquri_sub(host, 1, host.n - 1), a);
}
