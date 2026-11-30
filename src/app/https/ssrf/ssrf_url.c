#include "app/https/ssrf/ssrf.h"
#include "common/bytes/util/bytes.h"

/* "https://" */
#define SSRF_SCHEME_LEN 8
/* RFC 1035 2.3.4: labels are 63 octets or less */
#define SSRF_LABEL_MAX 63

static int ssrf_in(u8 c, u8 lo, u8 hi) { return c >= lo && c <= hi; }

static int ssrf_len_in(usz n, usz max) { return n > 0 && n <= max; }

static int ssrf_ldh(u8 c) {
  return ssrf_in(c, 'a', 'z') || ssrf_in(c, '0', '9') || c == '-';
}

static int ssrf_all(wired_span s, int (*ok)(u8)) {
  for (usz i = 0; i < s.n; i++) {
    if (!ok(s.p[i])) {
      return 0;
    }
  }
  return 1;
}

static int ssrf_label_edges(wired_span l) {
  return l.p[0] != '-' && l.p[l.n - 1] != '-';
}

static int ssrf_label_ok(wired_span l) {
  return ssrf_len_in(l.n, SSRF_LABEL_MAX) && ssrf_label_edges(l) &&
         ssrf_all(l, ssrf_ldh);
}

/* The number of labels, every one valid, or 0; *last gets the last one. */
static usz ssrf_labels(wired_span h, wired_span* last) {
  usz n = 0, i = 0, e;
  do {
    e     = bytes_find(h, i, '.');
    *last = wired_span_of(h.p + i, e - i);
    if (!ssrf_label_ok(*last)) {
      return 0;
    }
    n++;
    i = e + 1;
  } while (e < h.n);
  return n;
}

int ssrf_host_ok(wired_span host) {
  wired_span tld;
  return ssrf_len_in(host.n, SSRF_HOST_MAX) && ssrf_labels(host, &tld) >= 2 &&
         !ssrf_in(tld.p[0], '0', '9');
}

/* RFC 9112 3.2 origin-form: visible ASCII, no fragment */
static int ssrf_path_octet(u8 c) { return ssrf_in(c, 0x21, 0x7e) && c != '#'; }

static int ssrf_scheme(wired_span url) {
  return url.n >= SSRF_SCHEME_LEN &&
         bytes_span_eq(
             wired_span_of(url.p, SSRF_SCHEME_LEN),
             wired_span_of((const u8*)"https://", SSRF_SCHEME_LEN));
}

static wired_span ssrf_path_of(wired_span url, usz e) {
  if (e == url.n) {
    return wired_span_of((const u8*)"/", 1);
  }
  return wired_span_of(url.p + e, url.n - e);
}

int ssrf_url_ok(wired_span url, wired_span* host, wired_span* path) {
  usz e;
  if (!ssrf_scheme(url)) {
    return 0;
  }
  e     = bytes_find(url, SSRF_SCHEME_LEN, '/');
  *host = wired_span_of(url.p + SSRF_SCHEME_LEN, e - SSRF_SCHEME_LEN);
  *path = ssrf_path_of(url, e);
  return ssrf_host_ok(*host) && ssrf_all(*path, ssrf_path_octet);
}
