#include "app/https/ssrf/ssrf.h"

#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* SSRF policy, ported from examples/moqt_chat/nip05d: the TestHandle
 * domain rows, TestDomain253Accepted and the TestForbidden table. */

static wired_span ssrft_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static int ssrft_url(const char* url) {
  wired_span h = {0, 0}, p = {0, 0};
  return ssrf_url_ok(ssrft_s(url), &h, &p);
}

static int ssrft_host(const char* h) { return ssrf_host_ok(ssrft_s(h)); }

static void test_ssrf_url_split(void) {
  wired_span h = {0, 0}, p = {0, 0};
  CHECK(ssrf_url_ok(
      ssrft_s("https://example.com/.well-known/nostr.json?name=bob"), &h, &p));
  CHECK(bytes_span_eq(h, ssrft_s("example.com")));
  CHECK(bytes_span_eq(p, ssrft_s("/.well-known/nostr.json?name=bob")));
  CHECK(ssrf_url_ok(ssrft_s("https://example.com"), &h, &p));
  CHECK(bytes_span_eq(h, ssrft_s("example.com")));
  CHECK(bytes_span_eq(p, ssrft_s("/")));
  CHECK(ssrft_url("https://example.com/!~")); /* 0x21 and 0x7e */
}

static void test_ssrf_url_scheme(void) {
  CHECK(!ssrft_url("http://example.com/"));
  CHECK(!ssrft_url("HTTPS://example.com/"));
  CHECK(!ssrft_url("https:/example.com/"));
  CHECK(!ssrft_url("https://"));
  CHECK(!ssrft_url(""));
}

/* nip05d TestHandle bad-domain rows, as the URL authority */
static void test_ssrf_url_authority(void) {
  CHECK(!ssrft_url("https://127.0.0.1/"));
  CHECK(!ssrft_url("https://[::1]/"));
  CHECK(!ssrft_url("https://example.com:8443/"));
  CHECK(!ssrft_url("https://user@example.com/"));
  CHECK(!ssrft_url("https://ex\xc3\xa4mple.com/"));
  CHECK(!ssrft_url("https://example.com?x=1"));
}

static void test_ssrf_url_path_octets(void) {
  CHECK(!ssrft_url("https://example.com/a b"));
  CHECK(!ssrft_url("https://example.com/a\r\nHost: evil"));
  CHECK(!ssrft_url("https://example.com/a\x7f"));
  CHECK(!ssrft_url("https://example.com/a\x80"));
  CHECK(!ssrft_url("https://example.com/a#frag"));
  CHECK(!ssrft_url("https://example.com/a\x20"));
}

static void test_ssrf_url_host_rows(void) {
  CHECK(ssrft_host("example.com"));
  CHECK(ssrft_host("a-b.example.c0m"));
  CHECK(!ssrft_host("example.1com")); /* digit-led tld */
  CHECK(!ssrft_host("example.0x7f")); /* hex-looking tld */
  CHECK(!ssrft_host("localhost"));    /* single label */
  CHECK(!ssrft_host("example..com")); /* empty label */
  CHECK(!ssrft_host("-example.com")); /* hyphen edge */
  CHECK(!ssrft_host("example-.com")); /* hyphen edge */
  CHECK(!ssrft_host("example.com.")); /* empty last label */
  CHECK(!ssrft_host(".example.com")); /* empty first label */
  CHECK(!ssrft_host("Example.com"));  /* caller lower-cases */
  CHECK(!ssrft_host("ex_ample.com"));
  CHECK(!ssrft_host(""));
}

static u8 ssrft_long[300];

/* "a.a. ... a." + tail: 2*k + tail bytes */
static wired_span ssrft_dots(usz k, const char* tail) {
  usz t = wired_cstr_len(tail);
  for (usz i = 0; i < k; i++) {
    ssrft_long[2 * i]     = 'a';
    ssrft_long[2 * i + 1] = '.';
  }
  bytes_memcpy(ssrft_long + 2 * k, tail, t);
  return wired_span_of(ssrft_long, 2 * k + t);
}

static void test_ssrf_url_lengths(void) {
  wired_span d = ssrft_dots(125, "abc"); /* TestDomain253Accepted */
  CHECK(d.n == 253 && ssrf_host_ok(d));
  d = ssrft_dots(125, "abcd"); /* "domain 254" */
  CHECK(d.n == 254 && !ssrf_host_ok(d));
  bytes_memset(ssrft_long, 'a', 64);
  bytes_memcpy(ssrft_long + 64, ".com", 4);
  CHECK(!ssrf_host_ok(wired_span_of(ssrft_long, 68)));    /* label 64 */
  CHECK(ssrf_host_ok(wired_span_of(ssrft_long + 1, 67))); /* label 63 */
}

/* 1 when the address text is forbidden (nip05d forbidden()). */
static int ssrft_forbidden(const char* text) {
  sockaddr   sa = {0};
  wired_span s  = ssrft_s(text);
  u8         a4[4];
  if (iptext_v4_parse(s, a4)) {
    wired_udp_addr(&sa, 443, a4);
    return !ssrf_addr_ok(&sa, WIRED_AF_INET);
  }
  CHECK(iptext_v6_parse(s, sa.addr));
  sa.family = WIRED_AF_INET6;
  return !ssrf_addr_ok(&sa, WIRED_AF_INET6);
}

static const char* const ssrft_v4_rows[] = {
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "100.127.255.255", "224.0.0.1", "0.0.0.0", "255.255.255.255",
    "0.1.2.3", "192.0.0.192", "198.18.0.1", "198.19.255.255", "240.0.0.1",
    /* the deny-list edges the Go table leaves implicit */
    "172.31.255.255", "0.255.255.255", "10.255.255.255", "127.255.255.255",
    "192.168.255.255", "239.255.255.255", "11.0.0.0", "126.255.255.255",
    "128.0.0.0", "172.15.255.255", "198.17.255.255", "9.255.255.255"};
static const u8 ssrft_v4_want[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                   1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0};

static void test_ssrf_v4_table(void) {
  for (usz i = 0; i < sizeof(ssrft_v4_want); i++) {
    CHECK(ssrft_forbidden(ssrft_v4_rows[i]) == ssrft_v4_want[i]);
  }
  CHECK(!ssrft_forbidden("8.8.8.8"));
  CHECK(!ssrft_forbidden("100.128.0.1"));
  CHECK(!ssrft_forbidden("198.20.0.1"));
  CHECK(!ssrft_forbidden("192.0.1.1"));
  CHECK(!ssrft_forbidden("172.32.0.0"));
  CHECK(!ssrft_forbidden("100.63.255.255"));
  CHECK(!ssrft_forbidden("223.255.255.255"));
}

static void test_ssrf_v6_table(void) {
  static const char* const bad[] = {
      "::1",
      "fe80::1",
      "fc00::1",
      "fd12::1",
      "ff02::1",
      "::",
      "::ffff:8.8.8.8",
      "64:ff9b::a9fe:a9fe",
      "64:ff9b::a00:1",
      "64:ff9b:1::7f00:1",
      "2002:7f00:1::1",
      "2001:0::1",
      "2001:db8::1",
      "::7f00:1",
      "fec0::1",
      "4000::1",
      "1fff:ffff::1",
      "2001:0:ffff::1"};
  for (usz i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    CHECK(ssrft_forbidden(bad[i]));
  }
  CHECK(!ssrft_forbidden("2001:4860::8888"));
  CHECK(!ssrft_forbidden("2600::1"));
  CHECK(!ssrft_forbidden("2001:1::1"));    /* just past 2001::/32 */
  CHECK(!ssrft_forbidden("2003::1"));      /* just past 2002::/16 */
  CHECK(!ssrft_forbidden("2001:db9::1"));  /* just past 2001:db8::/32 */
  CHECK(!ssrft_forbidden("3fff:ffff::1")); /* top of 2000::/3 */
}

/* fe80::1%eth0: the zone (scope_id) never makes an address allowed; an
 * unknown family is refused. */
static void test_ssrf_addr_zone_family(void) {
  sockaddr sa = {0};
  CHECK(iptext_v6_parse(ssrft_s("fe80::1"), sa.addr));
  sa.scope_id = 2;
  CHECK(!ssrf_addr_ok(&sa, WIRED_AF_INET6));
  CHECK(iptext_v6_parse(ssrft_s("2600::1"), sa.addr));
  CHECK(!ssrf_addr_ok(&sa, 0));
}

void test_ssrf(void) {
  test_ssrf_url_split();
  test_ssrf_url_scheme();
  test_ssrf_url_authority();
  test_ssrf_url_path_octets();
  test_ssrf_url_host_rows();
  test_ssrf_url_lengths();
  test_ssrf_v4_table();
  test_ssrf_v6_table();
  test_ssrf_addr_zone_family();
}
