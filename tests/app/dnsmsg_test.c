#include "app/dns/dnsmsg/dnsmsg.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "test.h"

/* DNS message codec (RFC 1035 4.1). Responses are built from the query
 * bytes: header flags/counts patched, answer RRs appended. */

static wired_span dnst_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static u8  dnst_q[DNSMSG_QUERY_MAX];
static usz dnst_qn;
static u8  dnst_r[DNSMSG_UDP_MAX];

/* resp = query with flags, ANCOUNT an, then ans[0..n) appended */
static wired_span dnst_resp(u16 flags, u16 an, const u8* ans, usz n) {
  bytes_memcpy(dnst_r, dnst_q, dnst_qn);
  be_put_be16(dnst_r + 2, flags);
  be_put_be16(dnst_r + 6, an);
  bytes_memcpy(dnst_r + dnst_qn, ans, n);
  return wired_span_of(dnst_r, dnst_qn + n);
}

static usz dnst_parse(wired_span r, u8 addr[16]) {
  return dnsmsg_parse_answer(r, wired_span_of(dnst_q, dnst_qn), addr);
}

static void dnst_query(const char* host, u16 qtype) {
  dnst_qn = dnsmsg_build_query(dnst_q, 0x1234, dnst_s(host), qtype);
}

/* c0 0c (owner -> question name) A IN ttl 60 rdlen 4 93.184.216.34 */
static const u8 dnst_ans_a[] = {0xc0, 0x0c, 0, 1, 0,    1,    0,    0,
                                0,    0x3c, 0, 4, 0x5d, 0xb8, 0xd8, 0x22};

static void test_dnsmsg_query_bytes(void) {
  /* RFC 1035 4.1.1 header, by hand:
   *   ID 0x1234             -> 12 34
   *   QR0 op0 AA0 TC0 RD1   -> 01   (RD is bit 0 of the 3rd octet)
   *   RA0 Z0 RCODE0         -> 00
   *   QD 1, AN 0, NS 0, AR 0 -> 00 01 00 00 00 00 00 00
   * 4.1.2 question: "example.com" as length-prefixed labels
   *   07 'example' 03 'com' 00   (1+7+1+3+1 = 13 octets)
   *   QTYPE A 1 -> 00 01, QCLASS IN 1 -> 00 01
   * total 12 + 13 + 4 = 29 octets. */
  static const u8 want[29] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                              0x00, 0x00, 0x00, 0x00, 7,    'e',  'x',  'a',
                              'm',  'p',  'l',  'e',  3,    'c',  'o',  'm',
                              0,    0x00, 0x01, 0x00, 0x01};
  dnst_query("example.com", DNSMSG_TYPE_A);
  CHECK(dnst_qn == sizeof(want));
  CHECK(ct_diffn(dnst_q, want, sizeof(want)) == 0);
  /* AAAA differs only in QTYPE 28 = 0x001c */
  dnst_query("example.com", DNSMSG_TYPE_AAAA);
  CHECK(dnst_qn == 29 && dnst_q[25] == 0 && dnst_q[26] == 0x1c);
}

/* k labels of 'a' with the given lengths, dot-joined */
static wired_span dnst_name(u8* buf, const usz* lens, usz k) {
  usz o = 0;
  for (usz i = 0; i < k; i++) {
    bytes_memset(buf + o, 'a', lens[i]);
    o += lens[i];
    buf[o++] = '.';
  }
  return wired_span_of(buf, o - 1);
}

static void test_dnsmsg_query_name_bounds(void) {
  u8        q[DNSMSG_QUERY_MAX];
  u8        nm[300];
  const usz l63[]  = {63, 3};
  const usz l64[]  = {64, 3};
  const usz n253[] = {63, 63, 63, 61}; /* 253 chars: encoded 255 */
  const usz n254[] = {63, 63, 63, 62};
  CHECK(dnsmsg_build_query(q, 1, dnst_name(nm, l63, 2), 1) == 12 + 69 + 4);
  CHECK(dnsmsg_build_query(q, 1, dnst_name(nm, l64, 2), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_name(nm, n253, 4), 1) == 12 + 255 + 4);
  CHECK(dnsmsg_build_query(q, 1, dnst_name(nm, n254, 4), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_s(""), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_s("a..b"), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_s(".a"), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_s("a."), 1) == 0);
  CHECK(dnsmsg_build_query(q, 1, dnst_s("a"), 1) == 12 + 3 + 4);
}

static void test_dnsmsg_a(void) {
  u8 addr[16] = {0};
  dnst_query("example.com", DNSMSG_TYPE_A);
  CHECK(dnst_parse(dnst_resp(0x8180, 1, dnst_ans_a, 16), addr) == 4);
  CHECK(addr[0] == 93 && addr[1] == 184 && addr[2] == 216 && addr[3] == 34);
}

static void test_dnsmsg_aaaa(void) {
  static const u8 ans[]    = {0xc0, 0x0c, 0,    28,   0,    1,    0, 0, 0, 0x3c,
                              0,    16,   0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                              0,    0,    0,    0,    0,    0,    0, 1};
  u8              addr[16] = {0};
  dnst_query("example.com", DNSMSG_TYPE_AAAA);
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, sizeof(ans)), addr) == 16);
  CHECK(addr[0] == 0x20 && addr[3] == 0xb8 && addr[15] == 1);
}

static void test_dnsmsg_a_after_cname_picked(void) {
  /* www.example.com CNAME example.com (rdata 07 example c0 10 pointer into
   * the question), then an A whose owner is a pointer to the rdata */
  static const u8 ans[] = {
      0xc0, 0x0c, 0,   5,   0,   1,    0,   0,    0,    0x3c, 0,    10, 7,
      'e',  'x',  'a', 'm', 'p', 'l',  'e', 0xc0, 0x10, 0xc0, 0x2d, 0,  1,
      0,    1,    0,   0,   0,   0x3c, 0,   4,    10,   0,    0,    7};
  u8 addr[16] = {0};
  dnst_query("www.example.com", DNSMSG_TYPE_A);
  CHECK(dnst_parse(dnst_resp(0x8180, 2, ans, sizeof(ans)), addr) == 4);
  CHECK(addr[0] == 10 && addr[3] == 7);
  /* only the CNAME: no A, so nothing */
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 22), addr) == 0);
}

static void test_dnsmsg_txid_mismatch(void) {
  u8         addr[16];
  wired_span r;
  dnst_query("example.com", DNSMSG_TYPE_A);
  r = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[1] ^= 1;
  CHECK(dnst_parse(r, addr) == 0);
  CHECK(!dnsmsg_for_query(r, wired_span_of(dnst_q, dnst_qn)));
}

static void test_dnsmsg_question_mismatch(void) {
  u8         addr[16];
  wired_span r;
  dnst_query("example.com", DNSMSG_TYPE_A);
  r          = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[13] = 'f'; /* fxample */
  CHECK(dnst_parse(r, addr) == 0);
  r                   = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[dnst_qn - 3] = 28; /* QTYPE AAAA echoed for an A query */
  CHECK(dnst_parse(r, addr) == 0);
  /* QDCOUNT 2 */
  r         = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[5] = 2;
  CHECK(dnst_parse(r, addr) == 0);
}

static void test_dnsmsg_question_compressed_rejected(void) {
  /* question 03 www c0 1d: a pointer where the query has 07 'example' */
  u8         addr[16];
  wired_span r;
  dnst_query("www.example.com", DNSMSG_TYPE_A);
  r          = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[16] = 0xc0;
  dnst_r[17] = 0x1d;
  CHECK(dnst_parse(r, addr) == 0);
}

static void test_dnsmsg_case_insensitive(void) {
  u8         addr[16] = {0};
  wired_span r;
  dnst_query("example.com", DNSMSG_TYPE_A);
  r          = dnst_resp(0x8180, 1, dnst_ans_a, 16);
  dnst_r[13] = 'E';
  dnst_r[22] = 'O'; /* ExAmple.cOm as in DNS 0x20 */
  dnst_r[15] = 'A';
  CHECK(dnst_parse(r, addr) == 4);
}

static void test_dnsmsg_rcode_nxdomain(void) {
  u8 addr[16];
  dnst_query("example.com", DNSMSG_TYPE_A);
  CHECK(dnst_parse(dnst_resp(0x8183, 1, dnst_ans_a, 16), addr) == 0);
  /* still a response to our query (for the stub: NOADDR, not a stray) */
  CHECK(dnsmsg_for_query(
      dnst_resp(0x8183, 1, dnst_ans_a, 16), wired_span_of(dnst_q, dnst_qn)));
  /* QR=0 (our own query echoed) and a non-zero opcode fail too */
  CHECK(dnst_parse(dnst_resp(0x0180, 1, dnst_ans_a, 16), addr) == 0);
  CHECK(dnst_parse(dnst_resp(0x8980, 1, dnst_ans_a, 16), addr) == 0);
  /* ANCOUNT 0 */
  CHECK(dnst_parse(dnst_resp(0x8180, 0, dnst_ans_a, 16), addr) == 0);
}

static void test_dnsmsg_truncated_tc(void) {
  u8 addr[16];
  dnst_query("example.com", DNSMSG_TYPE_A);
  CHECK(dnst_parse(dnst_resp(0x8380, 1, dnst_ans_a, 16), addr) == 0);
}

static void test_dnsmsg_short_rdata(void) {
  u8 ans[16];
  u8 addr[16];
  dnst_query("example.com", DNSMSG_TYPE_A);
  bytes_memcpy(ans, dnst_ans_a, 16);
  ans[11] = 3; /* RDLENGTH 3 for an A */
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 15), addr) == 0);
  /* RDLENGTH 4 but the message ends early, at every cut */
  for (usz n = 0; n < 16; n++) {
    CHECK(dnst_parse(dnst_resp(0x8180, 1, dnst_ans_a, n), addr) == 0);
  }
  /* reserved label type 0x40 in an owner name */
  bytes_memcpy(ans, dnst_ans_a, 16);
  ans[0] = 0x40;
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 16), addr) == 0);
}

static void test_dnsmsg_trailing_garbage(void) {
  /* bytes after the chosen answer (an OPT/additional the resolver may
   * add) are not read: the answer still counts */
  u8 ans[20];
  u8 addr[16] = {0};
  dnst_query("example.com", DNSMSG_TYPE_A);
  bytes_memcpy(ans, dnst_ans_a, 16);
  bytes_memset(ans + 16, 0xff, 4);
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 20), addr) == 4);
  CHECK(addr[3] == 34);
  /* but garbage in place of the RR ANCOUNT promises fails */
  bytes_memset(ans, 0xff, 20);
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 20), addr) == 0);
}

static void test_dnsmsg_owner_labels(void) {
  /* owner name spelled out (07 example 03 com 00), not a pointer */
  static const u8 ans[]    = {7,   'e', 'x',  'a', 'm', 'p', 'l', 'e', 3,
                              'c', 'o', 'm',  0,   0,   1,   0,   1,   0,
                              0,   0,   0x3c, 0,   4,   10,  0,   0,   9};
  u8              addr[16] = {0};
  dnst_query("example.com", DNSMSG_TYPE_A);
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, sizeof(ans)), addr) == 4);
  CHECK(addr[0] == 10 && addr[3] == 9);
  /* a label running past the end of the message */
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 5), addr) == 0);
}

static void test_dnsmsg_short_message(void) {
  /* responses shorter than the query: never read past their end */
  static const usz cut[3] = {0, 11, 28};
  u8               addr[16];
  dnst_query("example.com", DNSMSG_TYPE_A); /* 29 octets */
  for (usz i = 0; i < 3; i++) {
    wired_span r = dnst_resp(0x8180, 1, dnst_ans_a, 16);
    r.n          = cut[i];
    CHECK(dnst_parse(r, addr) == 0);
    CHECK(!dnsmsg_for_query(r, wired_span_of(dnst_q, dnst_qn)));
  }
}

static void test_dnsmsg_class_and_rdlength(void) {
  u8 ans[28];
  u8 addr[16];
  dnst_query("example.com", DNSMSG_TYPE_A);
  /* AA=1 is accepted */
  CHECK(dnst_parse(dnst_resp(0x8580, 1, dnst_ans_a, 16), addr) == 4);
  /* class CH (3) A: not IN, so no answer */
  bytes_memcpy(ans, dnst_ans_a, 16);
  ans[5] = 3;
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 16), addr) == 0);
  /* A with RDLENGTH 5 */
  bytes_memcpy(ans, dnst_ans_a, 16);
  ans[11] = 5;
  ans[16] = 0;
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 17), addr) == 0);
  /* AAAA with RDLENGTH 4 */
  dnst_query("example.com", DNSMSG_TYPE_AAAA);
  bytes_memcpy(ans, dnst_ans_a, 16);
  ans[3] = 28;
  CHECK(dnst_parse(dnst_resp(0x8180, 1, ans, 16), addr) == 0);
  /* only A and AAAA queries are built */
  CHECK(dnsmsg_build_query(dnst_q, 1, dnst_s("example.com"), 5) == 0);
  CHECK(dnsmsg_build_query(dnst_q, 1, dnst_s("example.com"), 0) == 0);
}

static void test_dnsmsg_systemd_resolved_vector(void) {
  /* Captured 2026-11-30 from systemd-resolved (127.0.0.53, an independent
   * implementation) for this codec's own query: ID 0x1234, www.github.com
   * A. Answers: CNAME -> c0 10 (github.com in the question), then A
   * 20.27.177.113 owned by that pointer. */
  static const u8 resp[62] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
      0x00, 0x03, 0x77, 0x77, 0x77, 0x06, 0x67, 0x69, 0x74, 0x68, 0x75,
      0x62, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
      0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x02,
      0xc0, 0x10, 0xc0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
      0x32, 0x00, 0x04, 0x14, 0x1b, 0xb1, 0x71};
  u8 addr[16] = {0};
  dnst_query("www.github.com", DNSMSG_TYPE_A);
  CHECK(dnst_qn == 32);
  CHECK(dnst_parse(wired_span_of(resp, sizeof(resp)), addr) == 4);
  CHECK(addr[0] == 20 && addr[1] == 27 && addr[2] == 177 && addr[3] == 113);
}

void test_dnsmsg(void) {
  test_dnsmsg_query_bytes();
  test_dnsmsg_query_name_bounds();
  test_dnsmsg_a();
  test_dnsmsg_aaaa();
  test_dnsmsg_a_after_cname_picked();
  test_dnsmsg_txid_mismatch();
  test_dnsmsg_question_mismatch();
  test_dnsmsg_question_compressed_rejected();
  test_dnsmsg_case_insensitive();
  test_dnsmsg_rcode_nxdomain();
  test_dnsmsg_truncated_tc();
  test_dnsmsg_short_rdata();
  test_dnsmsg_trailing_garbage();
  test_dnsmsg_owner_labels();
  test_dnsmsg_short_message();
  test_dnsmsg_class_and_rdlength();
  test_dnsmsg_systemd_resolved_vector();
}
