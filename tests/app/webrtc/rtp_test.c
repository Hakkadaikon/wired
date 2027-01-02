#include "app/webrtc/rtp/rtp.h"

#include "common/bytes/util/bytes.h"
#include "rtp_vectors.h"
#include "test.h"

/* RTP packets (RFC 3550 5.1, 5.3.1, A.1) and header extensions (RFC 8285),
 * against packets written by pion/rtp. */

static int rtpt_is(wired_span got, const char* want, usz n) {
  return bytes_span_eq(got, wired_span_of((const u8*)want, n));
}

/* 3550-001, 015, 016; 8285-015, 016 */
static void test_rtp_one_byte_ext(void) {
  rtp_hdr    h;
  wired_span v, pkt = {rtpv_ext1, sizeof rtpv_ext1};
  u8         buf[64];
  wired_obuf out = obuf_of(buf, sizeof buf);
  CHECK(rtp_parse(pkt, &h) == 1);
  CHECK(h.marker == 1 && h.pt == 111 && h.seq == 65535);
  CHECK(h.ts == 0xdeadbeef && h.ssrc == 0x01020304);
  CHECK(h.ext_profile == 0xbede && h.ext.n == 8);
  CHECK(rtpt_is(h.payload, "\1\2\3", 3));
  CHECK(rtp_hdr_len(pkt) == sizeof rtpv_ext1 - 3);
  CHECK(rtp_ext_find(&h, 1, &v) == 1 && rtpt_is(v, "\xff", 1));
  CHECK(rtp_ext_find(&h, 4, &v) == 1 && rtpt_is(v, "vid0", 4));
  CHECK(rtp_ext_find(&h, 2, &v) == 0);
  CHECK(rtp_ext_find(&h, 0, &v) == 0);
  CHECK(rtp_write(&h, &out) == sizeof rtpv_ext1);
  CHECK(bytes_span_eq(wired_span_of(buf, out.len), pkt));
}

/* 3550-003, 006; 8285-019, 021 */
static void test_rtp_two_byte_ext(void) {
  rtp_hdr    h;
  wired_span v, pkt = {rtpv_ext2, sizeof rtpv_ext2};
  CHECK(rtp_parse(pkt, &h) == 1);
  CHECK(h.marker == 0 && h.pt == 96 && h.seq == 1 && h.ts == 2);
  CHECK(h.ssrc == 3 && rtpt_is(h.payload, "\x09\x08", 2));
  CHECK(rtp_ext_find(&h, 3, &v) == 1 && v.n == 0);
  CHECK(
      rtp_ext_find(&h, 200, &v) == 1 && rtpt_is(v, "twenty octets of it!", 20));
  CHECK(rtp_ext_find(&h, 201, &v) == 0);
  h.ext_profile = 0x100f; /* 8285-020: appbits are not looked at */
  CHECK(rtp_ext_find(&h, 200, &v) == 1);
  h.ext_profile = 0x1100;
  CHECK(rtp_ext_find(&h, 200, &v) == 0);
}

/* 1 when id is found in an extension of this profile with these octets. */
static int rtpt_find(u16 profile, const char* ext, usz n, u8 id) {
  wired_span v  = {0, 0};
  rtp_hdr    h  = {0};
  h.ext_profile = profile;
  h.ext         = wired_span_of((const u8*)ext, n);
  int found     = rtp_ext_find(&h, id, &v);
  CHECK(!found || (v.p >= h.ext.p && v.p + v.n <= h.ext.p + n));
  return found;
}

/* 8285-006, 011, 012, 014, 017 */
static void test_rtp_ext_stops(void) {
  CHECK(rtpt_find(
      0xbede,
      "\0\x10"
      "A\0\0\x20"
      "B\0",
      8, 2)); /* padding */
  CHECK(rtpt_find(
      0xbede,
      "\x10"
      "A\xf0\x20"
      "B\0\0\0",
      8, 1));
  CHECK(!rtpt_find(
      0xbede,
      "\x10"
      "A\xf0\x20"
      "B\0\0\0",
      8, 2)); /* ID 15 */
  CHECK(!rtpt_find(
      0xbede,
      "\xf0"
      "A\0\0",
      4, 15));
  CHECK(!rtpt_find(
      0xbede,
      "\x10"
      "A\x02\x20"
      "B\0\0\0",
      8, 2)); /* ID 0 */
  CHECK(rtpt_find(
      0xbede,
      "\x12"
      "ABC",
      4, 1));
  CHECK(!rtpt_find(
      0xbede,
      "\x13"
      "ABC",
      4, 1)); /* passes the end */
  CHECK(!rtpt_find(0xbede, "\0\0\0\x10", 4, 1));
  CHECK(rtpt_find(0x1000, "\0\1\1A", 4, 1));
  CHECK(!rtpt_find(0x1000, "\1\3AB", 4, 1));
  CHECK(!rtpt_find(0x1000, "\0\0\0\1", 4, 1)); /* no length octet */
  CHECK(!rtpt_find(0xbede, "", 0, 1));
}

static int rtpt_parses(const char* p, usz n) {
  rtp_hdr h;
  return rtp_parse(wired_span_of((const u8*)p, n), &h);
}

#define RTPT_TAIL "\x60\0\1\0\0\0\2\0\0\0\3"

/* 3550-002, 004, 005, 017 and 3711-005 */
static void test_rtp_rejects(void) {
  rtp_hdr h;
  CHECK(rtpt_parses("\x80" RTPT_TAIL, 12));
  CHECK(!rtpt_parses("\x80" RTPT_TAIL, 11));
  CHECK(!rtpt_parses("", 0));
  CHECK(!rtpt_parses("\x9f" RTPT_TAIL "x", 13)); /* GHSA-fvjh-wjqw-c2w9 */
  CHECK(!rtpt_parses("\x40" RTPT_TAIL "abcd", 16));
  CHECK(!rtpt_parses("\xc0" RTPT_TAIL "abcd", 16));
  CHECK(rtpt_parses("\x81" RTPT_TAIL "abcd", 16));
  CHECK(!rtpt_parses("\x81" RTPT_TAIL "abcd", 15));
  CHECK(!rtpt_parses("\x82" RTPT_TAIL "abcd", 16));
  CHECK(rtpt_parses("\x90" RTPT_TAIL "\xbe\xde\0\0", 16)); /* length 0 */
  CHECK(!rtpt_parses("\x90" RTPT_TAIL "\xbe\xde\0\0", 15));
  CHECK(!rtpt_parses("\x90" RTPT_TAIL "\xbe\xde\0\1abc", 19));
  CHECK(!rtpt_parses("\x90" RTPT_TAIL "\xbe\xde\xff\xff", 16));
  CHECK(!rtpt_parses("\xa0" RTPT_TAIL, 12));         /* no count octet */
  CHECK(!rtpt_parses("\xa0" RTPT_TAIL "abc\0", 16)); /* count 0 */
  CHECK(!rtpt_parses("\xa0" RTPT_TAIL "abc\5", 16));
  CHECK(rtpt_parses("\xa0" RTPT_TAIL "abc\4", 16)); /* padding only */
  CHECK(
      rtp_parse(wired_span_of((const u8*)"\xa0" RTPT_TAIL "abc\4", 16), &h) &&
      h.payload.n == 0);
}

/* 8285-013: an extension of 5 octets goes out as 8; all or nothing. No
 * octet of an earlier packet shows in the padding (GHSA-cm54-xp5w-wc34). */
static void test_rtp_write_limits(void) {
  u8         buf[64];
  wired_obuf out = obuf_of(buf, 12 + 4 + 8 + 2 - 1);
  rtp_hdr    h   = {0};
  bytes_memset(buf, 0xee, sizeof buf);
  h.pt          = 111;
  h.payload     = wired_span_of((const u8*)"xy", 2);
  h.ext_profile = 0xbede;
  h.ext         = wired_span_of((const u8*)"\x13vid0", 5);
  CHECK(rtp_write(&h, &out) == 0 && out.len == 0);
  out.cap++;
  CHECK(rtp_write(&h, &out) == out.cap);
  CHECK(
      rtpt_is(wired_span_of(buf + 12, 14), "\xbe\xde\0\2\x13vid0\0\0\0xy", 14));
}

/* 5761-001: both marker values of payload types 96-127, and RTCP 200-206. */
static void test_rtp_is_rtcp(void) {
  u8 p[2] = {0x80, 0};
  for (u32 b = 0; b < 256; b++) {
    p[1] = (u8)b;
    CHECK(rtp_is_rtcp(wired_span_of(p, 2)) == (b >= 192 && b <= 223));
  }
  CHECK(rtp_is_rtcp(wired_span_of(p, 1)) == 0);
}

static void test_rtp_seq_diff(void) {
  CHECK(rtp_seq_diff(5, 3) == 2 && rtp_seq_diff(3, 5) == -2);
  CHECK(rtp_seq_diff(1, 65535) == 2 && rtp_seq_diff(65535, 1) == -2);
  CHECK(rtp_seq_diff(32767, 0) == 32767 && rtp_seq_diff(32768, 0) == -32768);
  CHECK(rtp_seq_diff(7, 7) == 0);
}

void test_rtp(void) {
  test_rtp_one_byte_ext();
  test_rtp_two_byte_ext();
  test_rtp_ext_stops();
  test_rtp_rejects();
  test_rtp_write_limits();
  test_rtp_is_rtcp();
  test_rtp_seq_diff();
}
