#include "transport/io/socket/pxyhdr/pxyhdr.h"

#include <string.h>

#include "common/bytes/iptext/ipnet.h"
#include "test.h"

/* HAProxy's proxy-protocol.txt (2026/04/27): known answers are its own
 * example lines (2.1) and headers laid out by hand from the tables of 2.2. */

static wired_span pxt_str(const char* s) {
  return wired_span_of((const u8*)s, strlen(s));
}

/* Feed src the way a reader does, never past what pxyhdr_need asks for.
 * Returns the octets taken, or -1 when it was refused. */
static i64 pxt_read(wired_span src) {
  usz n = 0;
  i64 k = pxyhdr_need(wired_span_of(src.p, 0));
  while (k > 0 && n + (usz)k <= src.n) {
    n += (usz)k;
    k = pxyhdr_need(wired_span_of(src.p, n));
  }
  return k == 0 ? (i64)n : -1;
}

static int pxt_v1(const char* line, pxyhdr_addr* a) {
  wired_span s = pxt_str(line);
  i64        n = pxt_read(s);
  return n < 0 ? -1 : pxyhdr_client(wired_span_of(s.p, (usz)n), a);
}

static int pxt_ip_is(const pxyhdr_addr* a, const char* text) {
  ipnet n;
  return ipnet_parse(pxt_str(text), &n) && memcmp(n.ip, a->ip, 16) == 0;
}

/* 2.1: the examples of the text, with what follows left in the socket. */
static void test_pxyhdr_v1_examples(void) {
  const char* v4 =
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\nGET / HTTP/1.1\r\n";
  const char* max6 =
      "PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff "
      "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\nx";
  pxyhdr_addr a;
  CHECK(pxt_read(pxt_str(v4)) == 47);
  CHECK(pxt_v1(v4, &a) == PXYHDR_TCP);
  CHECK(pxt_ip_is(&a, "192.168.0.1") && a.port == 56324);
  CHECK(pxt_read(pxt_str(max6)) == 104);
  CHECK(pxt_v1(max6, &a) == PXYHDR_TCP);
  CHECK(pxt_ip_is(&a, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
  CHECK(a.port == 65535);
  CHECK(pxt_v1("PROXY TCP6 2001:db8::1 ::1 0 443\r\n", &a) == PXYHDR_TCP);
  CHECK(pxt_ip_is(&a, "2001:db8::1") && a.port == 0);
}

/* 2.1: UNKNOWN is accepted and everything up to CRLF ignored; the longest
 * one is 107 octets. */
static void test_pxyhdr_v1_unknown(void) {
  const char* worst =
      "PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff "
      "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
  pxyhdr_addr a;
  CHECK(pxt_read(pxt_str("PROXY UNKNOWN\r\nabc")) == 15);
  CHECK(pxt_v1("PROXY UNKNOWN\r\n", &a) == PXYHDR_OWN);
  CHECK(pxt_v1("PROXY UNKNOWN \r\n", &a) == PXYHDR_OWN);
  CHECK(strlen(worst) == 107);
  CHECK(pxt_v1(worst, &a) == PXYHDR_OWN);
}

/* 2.1: "There MUST be exactly one space" between fields, no leading zero in
 * an address or a port, the addresses in their family's form, CRLF. */
static void test_pxyhdr_v1_malformed(void) {
  static const char* const bad[] = {
      "PROXY TCP4  192.168.0.1 192.168.0.11 56324 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443 \r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443 1\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324\r\n",
      "PROXY TCP4 192.168.0.01 192.168.0.11 56324 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.256 56324 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 65536 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 0443 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 5632a 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 +5632 443\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324 \r\n",
      "PROXY TCP4 ::1 ::1 56324 443\r\n",
      "PROXY TCP6 192.168.0.1 192.168.0.11 56324 443\r\n",
      "PROXY TCP5 192.168.0.1 192.168.0.11 56324 443\r\n",
      "PROXY tcp4 192.168.0.1 192.168.0.11 56324 443\r\n",
      "PROXY TCP4\r\n\r\n\r\n\r\n",
      "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\n\r\n",
      "PROXY UNKNOWNS\r\n",
  };
  pxyhdr_addr a;
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(pxt_v1(bad[i], &a) == PXYHDR_BAD);
  }
}

/* No end within 107 octets, or another protocol's first octets: refused
 * before more is read. */
static void test_pxyhdr_v1_bounded(void) {
  u8 b[200];
  memset(b, 'a', sizeof b);
  memcpy(b, "PROXY UNKNOWN ", 14);
  CHECK(pxt_read(wired_span_of(b, sizeof b)) == -1);
  CHECK(pxyhdr_need(wired_span_of(b, 105)) == 2);
  CHECK(pxyhdr_need(wired_span_of(b, 106)) == -1);
  CHECK(pxyhdr_need(wired_span_of(b, 107)) == -1);
  b[105] = '\r';
  CHECK(pxyhdr_need(wired_span_of(b, 106)) == 1);
  CHECK(pxyhdr_need(pxt_str("\x16\x03\x01")) == -1);
  CHECK(pxyhdr_need(pxt_str("GET / HTTP/1.1")) == -1);
  CHECK(pxyhdr_need(pxt_str("PROXI")) == -1);
  CHECK(pxyhdr_need(pxt_str("PRO")) == 12);
}

/* 2.2's header with the 12 octets of its signature. */
static usz pxt_v2(u8* b, u8 cmd, u8 fam, u16 len) {
  static const u8 sig[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
                             0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
  memcpy(b, sig, 12);
  b[12] = cmd;
  b[13] = fam;
  b[14] = (u8)(len >> 8);
  b[15] = (u8)len;
  return 16u + len;
}

static int pxt_v2_read(const u8* b, usz cap, usz want, pxyhdr_addr* a) {
  i64 n = pxt_read(wired_span_of(b, cap));
  CHECK(n == (i64)want);
  return n < 0 ? -1 : pxyhdr_client(wired_span_of(b, (usz)n), a);
}

/* 2.2: TCP over IPv4 (0x11) and IPv6 (0x21), source address first, ports in
 * network byte order; TLVs (2.2.1 on) are behind them. */
static void test_pxyhdr_v2_tcp(void) {
  static const u8 a4[12] = {203, 0, 113,  7,    10,   0,
                            0,   1, 0xdc, 0x04, 0x01, 0xbb};
  static const u8 s6[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 9};
  static const u8 tlv[7] = {0x04, 0, 4, 0, 0, 0, 0}; /* PP2_TYPE_NOOP */
  u8              b[600] = {0};
  pxyhdr_addr     a;
  usz             n = pxt_v2(b, 0x21, 0x11, 12 + 7);
  memcpy(b + 16, a4, 12);
  memcpy(b + 28, tlv, 7);
  CHECK(pxt_v2_read(b, sizeof b, n, &a) == PXYHDR_TCP);
  CHECK(pxt_ip_is(&a, "203.0.113.7") && a.port == 56324);
  n = pxt_v2(b, 0x21, 0x21, 36);
  memset(b + 16, 0, 36);
  memcpy(b + 16, s6, 16);
  b[48] = 0x12;
  b[49] = 0x34;
  CHECK(pxt_v2_read(b, sizeof b, n, &a) == PXYHDR_TCP);
  CHECK(pxt_ip_is(&a, "2001:db8::9") && a.port == 0x1234);
}

/* 2.2: LOCAL uses the real endpoints, whatever its family says; so does a
 * transport the receiver does not handle. */
static void test_pxyhdr_v2_own(void) {
  static const u8 own[][2] = {{0x20, 0x00}, {0x20, 0x11}, {0x20, 0xff},
                              {0x21, 0x00}, {0x21, 0x12}, {0x21, 0x22},
                              {0x21, 0x31}, {0x21, 0x32}};
  u8              b[64]    = {0};
  pxyhdr_addr     a;
  for (usz i = 0; i < sizeof own / sizeof own[0]; i++) {
    usz n = pxt_v2(b, own[i][0], own[i][1], 20);
    CHECK(pxt_v2_read(b, sizeof b, n, &a) == PXYHDR_OWN);
  }
}

/* 2.2: "drop connections presenting unexpected values"; an address block
 * shorter than its family's is one. */
static void test_pxyhdr_v2_malformed(void) {
  static const u8 bad[][3] = {
      {0x22, 0x11, 12}, {0x11, 0x11, 12}, {0x31, 0x11, 12}, {0x21, 0x41, 36},
      {0x21, 0x13, 36}, {0x21, 0x11, 11}, {0x21, 0x21, 35}};
  u8          b[64] = {0};
  pxyhdr_addr a;
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    usz n = pxt_v2(b, bad[i][0], bad[i][1], bad[i][2]);
    CHECK(pxt_v2_read(b, sizeof b, n, &a) == PXYHDR_BAD);
  }
}

/* 2: both versions fit in 536 octets; more is not read. */
static void test_pxyhdr_v2_bounded(void) {
  u8 b[PXYHDR_MAX + 8] = {0};
  CHECK(pxt_v2(b, 0x20, 0, PXYHDR_MAX - 16) == PXYHDR_MAX);
  CHECK(pxt_read(wired_span_of(b, sizeof b)) == PXYHDR_MAX);
  pxt_v2(b, 0x20, 0, PXYHDR_MAX - 15);
  CHECK(pxyhdr_need(wired_span_of(b, 16)) == -1);
  pxt_v2(b, 0x20, 0, 0xffff);
  CHECK(pxyhdr_need(wired_span_of(b, 16)) == -1);
  CHECK(pxyhdr_need(wired_span_of(b, 11)) == 4);
  CHECK(pxyhdr_need(wired_span_of(b, 15)) == 1);
}

static int pxt_in(const char* nets, const char* ip) {
  ipnet n[4], a;
  usz   k = ipnet_list(pxt_str(nets), n, 4);
  CHECK(k && ipnet_parse(pxt_str(ip), &a));
  return ipnet_any(n, k, a.ip);
}

/* RFC 4632 3.1: the first n bits decide, on and off octet boundaries. */
static void test_ipnet_match(void) {
  CHECK(pxt_in("10.0.0.0/8", "10.255.1.2"));
  CHECK(!pxt_in("10.0.0.0/8", "11.0.0.0"));
  CHECK(pxt_in("172.16.0.0/12", "172.31.255.255"));
  CHECK(!pxt_in("172.16.0.0/12", "172.32.0.0"));
  CHECK(pxt_in("192.0.2.1", "192.0.2.1"));
  CHECK(!pxt_in("192.0.2.1", "192.0.2.0"));
  CHECK(pxt_in("0.0.0.0/0", "203.0.113.7"));
  CHECK(!pxt_in("0.0.0.0/0", "2001:db8::1"));
  CHECK(pxt_in("fdaa::/16,10.0.0.1", "fdaa:0:1::2"));
  CHECK(pxt_in("fdaa::/16,10.0.0.1", "10.0.0.1"));
  CHECK(!pxt_in("fdaa::/16,10.0.0.1", "fdab::"));
  CHECK(pxt_in("::/0", "2001:db8::1") && pxt_in("::/0", "10.0.0.1"));
  CHECK(pxt_in("::1/128", "::1") && !pxt_in("::1/128", "::"));
}

static void test_ipnet_malformed(void) {
  static const char* const bad[] = {
      "",
      "10.0.0.0/33",
      "::/129",
      "10.0.0.0/",
      "/8",
      "10.0.0/8",
      "10.0.0.0/8/8",
      "10.0.0.0/0008",
      "::/1x",
      "10.0.0.1,",
      ",10.0.0.1",
      "10.0.0.1, 10.0.0.2",
      "localhost",
      "::/-1",
      "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5",
  };
  ipnet n[4];
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(ipnet_list(pxt_str(bad[i]), n, 4) == 0);
  }
}

void test_pxyhdr(void) {
  test_pxyhdr_v1_examples();
  test_pxyhdr_v1_unknown();
  test_pxyhdr_v1_malformed();
  test_pxyhdr_v1_bounded();
  test_pxyhdr_v2_tcp();
  test_pxyhdr_v2_own();
  test_pxyhdr_v2_malformed();
  test_pxyhdr_v2_bounded();
  test_ipnet_match();
  test_ipnet_malformed();
}
