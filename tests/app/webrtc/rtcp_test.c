#include "app/webrtc/rtp/rtcp.h"

#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "app/webrtc/rtp/rtcp_tcc.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "rtp_vectors.h"
#include "test.h"

/* RTCP (RFC 3550 6, RFC 4585 6, RFC 5104 4.3.1, RFC 8888) against packets
 * written by pion/rtcp. */

static u8 rtcpt_buf[1500];

static wired_span rtcpt_str(const char* s, usz n) {
  return wired_span_of((const u8*)s, n);
}

/* The packets of the compounds in rtp_vectors.h. */
static const rtcp_rb rtcpt_rb[2] = {
    {0x01020304, 64, 5, 0x0001fffe, 273, 0xb7108000, 0x00054000},
    {0x05060708, 0, -2, 7, 0, 0, 0}};
static const rtcp_sr rtcpt_sr = {
    0xcafebabe, 0xe9a1b2c380000000, 0xfffffff0, 1000, 123456};

/* 3550-019, 020, 022, 054-056, 060, 064, 074-076, 080 */
static void test_rtcp_write_compound(void) {
  static const u32 bye[2] = {0xcafebabe, 0x11};
  wired_obuf       out    = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  usz              n      = rtcp_put_sr(&out, &rtcpt_sr, rtcpt_rb, 2);
  n += rtcp_put_sdes(
      &out, 0xcafebabe, rtcpt_str("a1B2c3D4", 8), rtcpt_str("v0", 2));
  n += rtcp_put_bye(&out, bye, 2);
  CHECK(n == sizeof rtcpv_sr);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpt_buf, out.len),
      wired_span_of(rtcpv_sr, sizeof rtcpv_sr)));
}

/* 4585-030..037, 041: runs merge into one PID, BLP pair across the wrap. */
static void test_rtcp_write_feedback(void) {
  static const u16 seq[6] = {65534, 65535, 0, 14, 15, 40};
  wired_obuf       out    = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  CHECK(rtcp_put_rr(&out, 0x99, rtcpt_rb, 1) == 32);
  CHECK(rtcp_put_nack(&out, 0x99, 0x01020304, seq, 6) == 24);
  CHECK(rtcp_put_pli(&out, 0x99, 0x01020304) == 12);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpt_buf, out.len),
      wired_span_of(rtcpv_nack, sizeof rtcpv_nack)));
  CHECK(rtcp_put_nack(&out, 1, 2, seq, 0) == 0); /* 4585-039 */
}

static int rtcpt_same_rb(const rtcp_rb* a, const rtcp_rb* b) {
  return a->ssrc == b->ssrc && a->fraction == b->fraction &&
         a->lost == b->lost && a->max_seq == b->max_seq &&
         a->jitter == b->jitter && a->lsr == b->lsr && a->dlsr == b->dlsr;
}

static void test_rtcp_read_compound(void) {
  wired_span dg  = {rtcpv_sr, sizeof rtcpv_sr}, t;
  usz        off = 0;
  rtcp_pkt   p;
  rtcp_sr    sr;
  rtcp_rb    rb;
  u32        ssrc = 0;
  CHECK(rtcp_check(dg, 0) == 1);
  CHECK(rtcp_next(dg, &off, &p) == 1 && p.pt == RTCP_PT_SR && p.count == 2);
  CHECK(rtcp_get_sr(&p, &sr) == 1);
  CHECK(sr.ssrc == rtcpt_sr.ssrc && sr.ntp == rtcpt_sr.ntp);
  CHECK(sr.rtp_ts == rtcpt_sr.rtp_ts && sr.packets == rtcpt_sr.packets);
  CHECK(sr.octets == rtcpt_sr.octets);
  CHECK(rtcp_get_sender(&p, &ssrc) == 1 && ssrc == 0xcafebabe);
  CHECK(rtcp_get_rb(&p, 0, &rb) == 1 && rtcpt_same_rb(&rb, &rtcpt_rb[0]));
  CHECK(rtcp_get_rb(&p, 1, &rb) == 1 && rtcpt_same_rb(&rb, &rtcpt_rb[1]));
  CHECK(rtcp_get_rb(&p, 2, &rb) == 0);
  CHECK(rtcp_get_bye(&p, 0, &ssrc) == 0);
  CHECK(rtcp_next(dg, &off, &p) == 1 && p.pt == RTCP_PT_SDES);
  CHECK(rtcp_get_sdes(&p, 0xcafebabe, RTCP_SDES_CNAME, &t) == 1);
  CHECK(bytes_span_eq(t, rtcpt_str("a1B2c3D4", 8)));
  CHECK(rtcp_get_sdes(&p, 0xcafebabe, RTCP_SDES_MID, &t) == 1);
  CHECK(bytes_span_eq(t, rtcpt_str("v0", 2)));
  CHECK(rtcp_get_sdes(&p, 0xcafebabe, 2, &t) == 0);
  CHECK(rtcp_get_sdes(&p, 1, RTCP_SDES_CNAME, &t) == 0);
  CHECK(rtcp_get_sender(&p, &ssrc) == 0 && rtcp_get_sr(&p, &sr) == 0);
  CHECK(rtcp_next(dg, &off, &p) == 1 && p.pt == RTCP_PT_BYE);
  CHECK(rtcp_get_bye(&p, 1, &ssrc) == 1 && ssrc == 0x11);
  CHECK(rtcp_get_bye(&p, 2, &ssrc) == 0);
  CHECK(rtcp_next(dg, &off, &p) == 0 && off == dg.n);
}

static void test_rtcp_read_feedback(void) {
  static const u16 want[6] = {65534, 65535, 0, 14, 15, 40};
  wired_span       dg      = {rtcpv_nack, sizeof rtcpv_nack};
  usz              off     = 0;
  rtcp_pkt         p;
  rtcp_fb          fb;
  u32              pos = 0;
  u16              seq = 0;
  CHECK(rtcp_check(dg, 0) == 1);
  CHECK(rtcp_next(dg, &off, &p) == 1 && p.pt == RTCP_PT_RR);
  CHECK(rtcp_next(dg, &off, &p) == 1);
  CHECK(rtcp_get_fb(&p, RTCP_PT_RTPFB, RTCP_FMT_NACK, &fb) == 1);
  CHECK(rtcp_get_fb(&p, RTCP_PT_PSFB, RTCP_FMT_PLI, &fb) == 0);
  CHECK(fb.sender == 0x99 && fb.media == 0x01020304);
  for (usz i = 0; i < 6; i++) {
    CHECK(rtcp_nack_next(&fb, &pos, &seq) == 1 && seq == want[i]);
  }
  CHECK(rtcp_nack_next(&fb, &pos, &seq) == 0);
  CHECK(rtcp_next(dg, &off, &p) == 1);
  CHECK(rtcp_get_fb(&p, RTCP_PT_PSFB, RTCP_FMT_PLI, &fb) == 1);
  CHECK(fb.media == 0x01020304 && fb.fci.n == 0);
}

/* 4585-036: BLP bit 16 is PID + 16; an unfinished pair is left out. */
static void test_rtcp_nack_bounds(void) {
  rtcp_fb fb  = {1, 2, rtcpt_str("\xff\xff\x80\x00\x00\x05\x00", 7)};
  u32     pos = 0;
  u16     seq = 0;
  CHECK(rtcp_nack_next(&fb, &pos, &seq) == 1 && seq == 65535);
  CHECK(rtcp_nack_next(&fb, &pos, &seq) == 1 && seq == 15);
  CHECK(rtcp_nack_next(&fb, &pos, &seq) == 0);
  fb.fci.n = 0;
  pos      = 0;
  CHECK(rtcp_nack_next(&fb, &pos, &seq) == 0);
}

static void test_rtcp_read_fir(void) {
  wired_span dg  = {rtcpv_fir, sizeof rtcpv_fir};
  usz        off = 0;
  rtcp_pkt   p;
  rtcp_fb    fb;
  rtcp_fir   fir;
  CHECK(rtcp_check(dg, 1) == 1); /* reduced size (RFC 5506) */
  CHECK(rtcp_check(dg, 0) == 0);
  CHECK(rtcp_next(dg, &off, &p) == 1);
  CHECK(rtcp_get_fb(&p, RTCP_PT_PSFB, RTCP_FMT_FIR, &fb) == 1);
  CHECK(rtcp_get_fir(&fb, 0, &fir) && fir.ssrc == 0x01020304);
  CHECK(fir.seq == 200);
  CHECK(rtcp_get_fir(&fb, 1, &fir) && fir.ssrc == 0x55 && fir.seq == 1);
  CHECK(rtcp_get_fir(&fb, 2, &fir) == 0);
  fb.fci.n = 15; /* 5104-017: not a multiple of 8 */
  CHECK(rtcp_get_fir(&fb, 0, &fir) == 0);
}

static int rtcpt_ok(const char* s, usz n, int rsize) {
  return rtcp_check(rtcpt_str(s, n), rsize);
}

#define RTCPT_RR "\x80\xc9\0\1\0\0\0\1"

/* 3550-027, 057, 093, 094; 4585-033 */
static void test_rtcp_check(void) {
  CHECK(rtcpt_ok(RTCPT_RR, 8, 0));
  CHECK(!rtcpt_ok(RTCPT_RR, 7, 0));
  CHECK(!rtcpt_ok(RTCPT_RR "\x80", 9, 0));
  CHECK(!rtcpt_ok("", 0, 1));
  CHECK(!rtcpt_ok(RTCPT_RR "\x40\xcc\0\0", 12, 0)); /* version 1 */
  CHECK(!rtcpt_ok(RTCPT_RR "\x80\xcc\0\1", 12, 0)); /* length too long */
  CHECK(rtcpt_ok(RTCPT_RR "\x80\xd0\0\0", 12, 0));  /* unknown type */
  CHECK(!rtcpt_ok("\x80\xd0\0\0" RTCPT_RR, 12, 0)); /* not first */
  CHECK(rtcpt_ok("\x80\xd0\0\0" RTCPT_RR, 12, 1));
  CHECK(rtcpt_ok(RTCPT_RR "\xa0\xcc\0\1\0\0\0\4", 16, 0));
  CHECK(!rtcpt_ok(RTCPT_RR "\xa0\xcc\0\1\0\0\0\4" RTCPT_RR, 24, 0));
  CHECK(!rtcpt_ok(RTCPT_RR "\xa0\xcc\0\1\0\0\0\0", 16, 0));
  CHECK(!rtcpt_ok(RTCPT_RR "\xa0\xcc\0\1\0\0\0\3", 16, 0));
  CHECK(!rtcpt_ok(RTCPT_RR "\xa0\xcc\0\1\0\0\0\x8", 16, 0));
  CHECK(!rtcpt_ok("\xa0\xc9\0\2\0\0\0\1\0\0\0\4", 12, 0));
  CHECK(!rtcpt_ok("\xa0\xcd\0\0", 4, 1)); /* P without an octet for it */
}

/* Padding is not part of the body. */
static void test_rtcp_padding_removed(void) {
  usz      off = 0;
  rtcp_pkt p;
  CHECK(rtcp_next(rtcpt_str("\xa0\xcc\0\3abcdefgh\0\0\0\4", 16), &off, &p));
  CHECK(p.body.n == 8 && off == 16);
}

/* 3550-072, 073, 077, 082: counts that pass the packet's own length. */
static void test_rtcp_short_bodies(void) {
  rtcp_pkt   p = {RTCP_PT_RR, 1, {rtcpv_sr, 27}};
  rtcp_rb    rb;
  rtcp_sr    sr;
  u32        ssrc;
  wired_span t;
  CHECK(rtcp_get_rb(&p, 0, &rb) == 0 && rtcp_get_sender(&p, &ssrc) == 0);
  p.body.n = 28;
  CHECK(rtcp_get_rb(&p, 0, &rb) == 1);
  p.body.n = 32; /* a profile extension after the block */
  CHECK(rtcp_get_rb(&p, 0, &rb) == 1 && rtcp_get_rb(&p, 1, &rb) == 0);
  p = (rtcp_pkt){RTCP_PT_SR, 0, {rtcpv_sr, 23}};
  CHECK(rtcp_get_sr(&p, &sr) == 0);
  p = (rtcp_pkt){RTCP_PT_BYE, 2, {rtcpv_sr, 7}};
  CHECK(rtcp_get_bye(&p, 0, &ssrc) == 0);
  p = (rtcp_pkt){RTCP_PT_SDES, 1, rtcpt_str("\0\0\0\7\1\5abcd", 10)};
  CHECK(rtcp_get_sdes(&p, 7, 1, &t) == 0);
  p.body = rtcpt_str("\0\0\0\7\1", 5);
  CHECK(rtcp_get_sdes(&p, 7, 1, &t) == 0);
  p.body = rtcpt_str("\0\0\0\6\1\2ab\0\0\0\0\0\0\0\7\1\1x\0", 20);
  CHECK(rtcp_get_sdes(&p, 7, 1, &t) == 1 && t.n == 1 && t.p[0] == 'x');
  p = (rtcp_pkt){RTCP_PT_PSFB, RTCP_FMT_PLI, {rtcpv_sr, 7}};
  rtcp_fb fb;
  CHECK(rtcp_get_fb(&p, RTCP_PT_PSFB, RTCP_FMT_PLI, &fb) == 0);
}

/* CVE-2021-43804: a BYE reason longer than the packet is not looked at.
 * CVE-2021-43845, CVE-2026-136626: XR and APP go past as unread bodies. */
static void test_rtcp_ignored_parts(void) {
  rtcp_pkt p;
  rtcp_fb  fb;
  u32      ssrc = 0;
  usz      off  = 0;
  CHECK(rtcp_next(
      rtcpt_str(
          "\x81\xcb\0\2\0\0\0\7\xff"
          "abc",
          12),
      &off, &p));
  CHECK(rtcp_get_bye(&p, 0, &ssrc) == 1 && ssrc == 7);
  off = 0;
  CHECK(rtcp_next(rtcpt_str("\x80\xcf\0\2\0\0\0\7\4\0\xff\xff", 12), &off, &p));
  CHECK(rtcp_get_fb(&p, RTCP_PT_RTPFB, RTCP_FMT_NACK, &fb) == 0);
  CHECK(rtcp_get_sender(&p, &ssrc) == 0 && p.body.n == 8);
  off = 0;
  CHECK(rtcp_next(rtcpt_str("\x80\xcc\0\0", 4), &off, &p) && p.body.n == 0);
}

/* CVE-2026-116784: a NACK that claims more pairs than the datagram has. */
static void test_rtcp_nack_declared_length(void) {
  u8       b[sizeof rtcpv_nack];
  usz      off = 32;
  rtcp_pkt p;
  bytes_memcpy(b, rtcpv_nack, sizeof b);
  be_put_be16(b + 34, 0xffff);
  CHECK(rtcp_check(wired_span_of(b, sizeof b), 0) == 0);
  CHECK(rtcp_next(wired_span_of(b, sizeof b), &off, &p) == 0 && off == 32);
}

/* 3550-021, 065, 076: clamped loss, an empty RR, four zero octets after
 * items that end on the boundary, and all or nothing. */
static void test_rtcp_write_edges(void) {
  rtcp_rb    rb  = {1, 0, 0x7fffffff, 0, 0, 0, 0};
  wired_obuf out = obuf_of(rtcpt_buf, 31);
  CHECK(rtcp_put_rr(&out, 1, &rb, 1) == 0 && out.len == 0);
  CHECK(rtcp_put_rr(&out, 1, 0, 0) == 8);
  out = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  CHECK(rtcp_put_rr(&out, 1, &rb, 32) == 0);
  CHECK(rtcp_put_rr(&out, 1, &rb, 1) == 32);
  CHECK(rtcpt_buf[13] == 0x7f && rtcpt_buf[14] == 0xff);
  rb.lost = -0x7fffffff;
  out.len = 0;
  CHECK(rtcp_put_rr(&out, 1, &rb, 1) == 32);
  CHECK(rtcpt_buf[13] == 0x80 && rtcpt_buf[14] == 0 && rtcpt_buf[15] == 0);
  out.len = 0;
  bytes_memset(rtcpt_buf, 0xee, sizeof rtcpt_buf); /* GHSA-cm54-xp5w-wc34 */
  CHECK(rtcp_put_sdes(&out, 1, rtcpt_str("ab", 2), rtcpt_str("", 0)) == 16);
  CHECK(rtcpt_buf[12] == 0 && rtcpt_buf[15] == 0 && rtcpt_buf[3] == 3);
  CHECK(
      rtcp_put_sdes(&out, 1, wired_span_of(rtcpt_buf, 256), rtcpt_str("", 0)) ==
      0);
  CHECK(out.len == 16);
}

static rtcp_cc_log rtcpt_cc[2];

/* RFC 8888 3.1: the same report as pion's from logged arrivals. */
static void test_rtcp_ccfb_write(void) {
  const u64  now = 100000;
  wired_obuf out = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  usz        at  = 0;
  bytes_memset(rtcpt_buf, 0xee, sizeof rtcpt_buf); /* GHSA-cm54-xp5w-wc34 */
  rtcp_cc_init(&rtcpt_cc[0], 0x01020304);
  rtcp_cc_init(&rtcpt_cc[1], 0x05060708);
  rtcp_cc_on_rtp(&rtcpt_cc[0], now - 500, 65534, 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], now, 0, 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], now + 5, 0, 3); /* a CE copy, later */
  rtcp_cc_on_rtp(&rtcpt_cc[1], now - 9000, 9, 0);
  rtcp_cc_on_rtp(&rtcpt_cc[1], now + 1, 10, 0);
  CHECK(
      rtcp_put_ccfb(&out, 0x99, now, 0x0000123456780000, rtcpt_cc, 2, &at) ==
      sizeof rtcpv_ccfb);
  CHECK(at == 2);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpt_buf, out.len),
      wired_span_of(rtcpv_ccfb, sizeof rtcpv_ccfb)));
}

/* One report over stream 0; the block read back. */
static rtcp_cc_block rtcpt_report(u64 now) {
  wired_obuf    out = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  usz           off = 0, at = 0, from = 0;
  rtcp_pkt      p;
  rtcp_cc_block b = {0, 0, {0, 0}};
  CHECK(rtcp_put_ccfb(&out, 1, now, 0, rtcpt_cc, 1, &from) == out.len);
  CHECK(rtcp_next(wired_span_of(rtcpt_buf, out.len), &off, &p) == 1);
  CHECK(rtcp_cc_next(&p, &at, &b) == 1);
  CHECK(rtcp_cc_next(&p, &at, &b) == 0);
  return b;
}

/* Ranges follow each other, a late packet widens the next one, and no
 * report says a packet reported as received is not. */
static void test_rtcp_ccfb_ranges(void) {
  rtcp_cc_block  b;
  rtcp_cc_metric m;
  rtcp_cc_init(&rtcpt_cc[0], 7);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 10, 100, 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 11, 102, 0);
  b = rtcpt_report(20);
  CHECK(b.ssrc == 7 && b.begin == 100 && b.metrics.n == 6);
  CHECK(rtcp_cc_get(&b, 1, &m) == 1 && m.received == 0);
  CHECK(rtcp_cc_get(&b, 3, &m) == 0);
  b = rtcpt_report(30); /* nothing new */
  CHECK(b.begin == 102 && b.metrics.n == 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 31, 101, 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 32, 104, 0);
  b = rtcpt_report(40);
  CHECK(b.begin == 101 && b.metrics.n == 8);
  CHECK(rtcp_cc_get(&b, 1, &m) == 1 && m.received == 1);
  CHECK(rtcp_cc_get(&b, 2, &m) == 1 && m.received == 0);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 50, 1000, 0);
  b = rtcpt_report(60); /* the newest RTCP_CC_LOG */
  CHECK(b.begin == 1001 - RTCP_CC_LOG);
  CHECK(b.metrics.n == 2 * RTCP_CC_LOG);
  rtcp_cc_on_rtp(&rtcpt_cc[0], 61, 1000 - RTCP_CC_LOG, 0); /* too old */
  CHECK(rtcpt_report(70).metrics.n == 0);
}

/* Every live stream is reported on, in as many packets as it takes. */
static void test_rtcp_ccfb_split(void) {
  static rtcp_cc_log l[4];
  wired_obuf         out;
  usz                at = 0, n = 0, len;
  for (u32 i = 0; i < 4; i++) {
    rtcp_cc_init(&l[i], i);
    for (u16 s = 0; i != 1 && s < 200; s++) { /* 408 octets each */
      rtcp_cc_on_rtp(&l[i], 10, s, 0);
    }
  }
  out = obuf_of(rtcpt_buf, 419);
  CHECK(rtcp_put_ccfb(&out, 9, 20, 0, l, 4, &at) == 0 && at == 0);
  out = obuf_of(rtcpt_buf, 1000);
  while ((len = rtcp_put_ccfb(&out, 9, 20, 0, l, 4, &at)) != 0) {
    CHECK(len == (n ? 420 : 828) && at == (n ? 4 : 3));
    out.len = 0;
    n++;
  }
  CHECK(n == 2 && out.len == 0);
  at        = 3; /* the one that did not fit is gone */
  l[3].live = 0;
  CHECK(rtcp_put_ccfb(&out, 9, 20, 0, l, 4, &at) == 0 && at == 4);
}

/* ---- transport-wide feedback ---- */

/* Both directions against octets worked out by hand from the draft's 3.1: 3
 * at 1000 ms, 4 missing, 5 at 1010 ms, 6 at 1009 ms. 1000 ms are 15 times 64
 * and 40 ms. */
static const u8 rtcpv_tcc[] = {
    0x8f, 205,  0,    6,    0, 0, 0,  1, 0, 0, 0, 2, /* head */
    0,    3,    0,    4,    0, 0, 15, 7, /* 4 from 3 on, 15 * 64, no. 7 */
    0xd1, 0x80,                    /* 2 bits each: small, none, small, large */
    160,  40,   0xff, 0xfc, 0, 0}; /* 40 ms, 10 ms, -1 ms */

static void test_rtcp_tcc_put(void) {
  rtcp_cc_log l;
  u8          count = 7;
  wired_obuf  out   = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  rtcp_cc_init(&l, 0);
  CHECK(rtcp_put_tcc(&out, 1, 2, &l, &count) == 0);
  rtcp_cc_on_rtp(&l, 1000, 3, 0);
  rtcp_cc_on_rtp(&l, 1009, 6, 0);
  rtcp_cc_on_rtp(&l, 1010, 5, 0);
  out.cap = 30;
  CHECK(rtcp_put_tcc(&out, 1, 2, &l, &count) == 0 && count == 7);
  out.cap = sizeof rtcpt_buf;
  CHECK(rtcp_put_tcc(&out, 1, 2, &l, &count) == sizeof rtcpv_tcc);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpt_buf, out.len),
      wired_span_of(rtcpv_tcc, sizeof rtcpv_tcc)));
  CHECK(count == 8 && rtcp_put_tcc(&out, 1, 2, &l, &count) == 0);
  out.len = 0;
  rtcp_cc_on_rtp(&l, 1020, 4, 0); /* 3.1.1: what was reported is not again */
  CHECK(rtcp_put_tcc(&out, 1, 2, &l, &count) == 24);
  CHECK(rtcpt_buf[13] == 4 && rtcpt_buf[15] == 3);
  CHECK(rtcpt_buf[20] == 0xd0 && rtcpt_buf[21] == 0);
}

static int rtcpt_tcc(const u8* fci, usz n, rtcp_tcc_rd* r) {
  rtcp_pkt p = {RTCP_PT_RTPFB, RTCP_FMT_TCC, {rtcpt_buf, 8 + n}};
  bytes_memset(rtcpt_buf, 0, 8);
  bytes_memcpy(rtcpt_buf + 8, fci, n);
  return rtcp_tcc_open(&p, r);
}

static void test_rtcp_tcc_get(void) {
  rtcp_tcc_rd  r;
  rtcp_tcc_pkt k;
  CHECK(rtcpt_tcc(rtcpv_tcc + 12, sizeof rtcpv_tcc - 12, &r) == 1);
  CHECK(rtcp_tcc_next(&r, &k) && k.seq == 3 && k.got && k.at == 4000);
  CHECK(rtcp_tcc_next(&r, &k) && k.seq == 4 && !k.got && !k.when);
  CHECK(rtcp_tcc_next(&r, &k) && k.seq == 5 && k.when && k.at == 4040);
  CHECK(rtcp_tcc_next(&r, &k) && k.seq == 6 && k.at == 4036);
  CHECK(rtcp_tcc_next(&r, &k) == 0);
}

/* 3.1.3, 3.1.4: runs, an empty one among them, and the draft's example of
 * one-bit symbols; and a time before the zero of the clock. */
static void test_rtcp_tcc_chunks(void) {
  static const u8 b[] = {0xff, 0xff, 0, 18, 0xff, 0xff, 0xff, 0,
                         0x60, 2,    0, 0,  0,    2,    0x9f, 0x1c,
                         1,    2,    3, 4,  5,    6,    7,    8};
  rtcp_tcc_rd     r;
  rtcp_tcc_pkt    k;
  u32             got = 0, n = 0;
  CHECK(rtcpt_tcc(b, sizeof b, &r) == 1);
  while (rtcp_tcc_next(&r, &k)) {
    got |= (u32)k.got << n++;
    CHECK(k.when == (k.got && n > 2));
  }
  /* 2 without a time, 2 missing, then 0 11111 000 111 00 */
  CHECK(n == 18 && got == 0xe3e3);
  CHECK(k.seq == 16 && r.at == -256 + 36);
}

/* A report of Firefox 152 as it came: two octets of padding. */
static void test_rtcp_tcc_firefox(void) {
  static const u8  b[28] = {0xaf, 0xcd, 0,    6,    0x86, 0xa7, 0x15,
                            0xad, 0x65, 0x6d, 0x1f, 0x58, 0,    0xdc,
                            0,    4,    0,    0x10, 0x8f, 0x37, 0x20,
                            4,    0x58, 0x3c, 0x1f, 0x30, 0,    2};
  const wired_span dg    = wired_span_of(b, sizeof b);
  const i64        t0    = 0x108fll * 64 * RTCP_TCC_PER_MS;
  rtcp_tcc_rd      r;
  rtcp_tcc_pkt     k;
  rtcp_pkt         p;
  usz              off = 0;
  CHECK(rtcp_check(dg, 1) && rtcp_next(dg, &off, &p) && off == sizeof b);
  CHECK(rtcp_tcc_open(&p, &r) && rtcp_tcc_next(&r, &k));
  CHECK(k.seq == 220 && k.got && k.at == t0 + 0x58);
  CHECK(rtcp_tcc_next(&r, &k) && rtcp_tcc_next(&r, &k));
  CHECK(rtcp_tcc_next(&r, &k) && k.seq == 223);
  CHECK(k.at == t0 + 0x58 + 0x3c + 0x1f + 0x30 && !rtcp_tcc_next(&r, &k));
}

static void test_rtcp_tcc_refused(void) {
  static const u8 big[]  = {0, 0, 8, 1, 0, 0, 0, 0, 0x08, 1, 0, 0};
  static const u8 cut[]  = {0, 0, 0, 20, 0, 0, 0, 0, 0xbf, 0xff, 0, 0};
  static const u8 none[] = {0, 0, 0, 2, 0, 0, 0, 0, 0x40, 2, 0, 1};
  rtcp_tcc_rd     r;
  rtcp_tcc_pkt    k;
  rtcp_pkt        p = {RTCP_PT_PSFB, RTCP_FMT_TCC, {rtcpt_buf, 20}};
  CHECK(rtcpt_tcc(big, sizeof big, &r) == 0); /* over RTCP_TCC_MAX */
  CHECK(rtcpt_tcc(cut, 10, &r) == 0);         /* 14 of 20 */
  CHECK(rtcpt_tcc(cut, 4, &r) == 0);
  CHECK(rtcp_tcc_open(&p, &r) == 0);
  CHECK(rtcpt_tcc(none, sizeof none, &r) == 1);
  CHECK(rtcp_tcc_next(&r, &k) == 1);
  CHECK(rtcp_tcc_next(&r, &k) == 0 && rtcp_tcc_next(&r, &k) == 0);
}

/* goog-remb: the packet Chrome sent for 8927168 bit/s, as pion's tests have
 * it, and its largest value. */
static void test_rtcp_remb(void) {
  static const u8 want[24] = {143, 206, 0,  5,   0,  0,   0,   1,
                              0,   0,   0,  0,   82, 69,  77,  66,
                              1,   26,  32, 223, 72, 116, 237, 22};
  const u32       ssrc     = 1215622422;
  wired_obuf      out      = obuf_of(rtcpt_buf, sizeof rtcpt_buf);
  rtcp_pkt        p        = {RTCP_PT_PSFB, RTCP_FMT_AFB, {want + 4, 20}};
  u8              b[20];
  u64             bps = 0;
  CHECK(rtcp_get_remb(&p, &bps) == 1 && bps == 8927168);
  CHECK(rtcp_put_remb(&out, 1, 8927168, &ssrc, 1) == 24);
  CHECK(bytes_span_eq(wired_span_of(rtcpt_buf, 24), wired_span_of(want, 24)));
  out.len = 0;
  CHECK(rtcp_put_remb(&out, 1, 8927167, &ssrc, 1) == 24);
  CHECK(rtcpt_buf[19] == 222); /* never more than asked for */
  bytes_memcpy(b, want + 4, sizeof b);
  p.body = wired_span_of(b, sizeof b);
  b[13] = b[14] = b[15] = 0xff;
  CHECK(rtcp_get_remb(&p, &bps) == 1 && bps == (u64)-1);
  b[13] = 0;
  b[14] = 0;
  b[15] = 0;
  CHECK(rtcp_get_remb(&p, &bps) == 1 && bps == 0);
  b[8] = 'X';
  CHECK(rtcp_get_remb(&p, &bps) == 0);
  p.body = wired_span_of(want + 4, 12);
  CHECK(rtcp_get_remb(&p, &bps) == 0);
}

/* RFC 3550 6.5: the chunks with an item, past those without it; a length
 * that passes the end stops the walk (3550-077). */
static void test_rtcp_sdes_walk(void) {
  static const u8 b[] = {0, 0, 0, 1, 1,  1, 'a', 0,               /* CNAME */
                         0, 0, 0, 2, 15, 1, '7', 1, 1, 'b', 0, 0, /* MID */
                         0, 0, 0, 3, 15, 1, '8', 0};
  rtcp_pkt        p   = {RTCP_PT_SDES, 3, {b, sizeof b}};
  usz             off = 0;
  u32             ssrc;
  wired_span      mid;
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 1);
  CHECK(ssrc == 2 && mid.n == 1 && mid.p[0] == '7');
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 1);
  CHECK(ssrc == 3 && mid.p[0] == '8');
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 0);
  off      = 0;
  p.body.n = sizeof b - 2;
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 1);
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 0);
  p.pt = RTCP_PT_BYE;
  off  = 0;
  CHECK(rtcp_sdes_next(&p, &off, RTCP_SDES_MID, &ssrc, &mid) == 0);
}

static void test_rtcp_ccfb_read(void) {
  rtcp_pkt       p = {RTCP_PT_RTPFB, RTCP_FMT_CCFB, {rtcpv_ccfb + 4, 36}};
  rtcp_cc_block  b;
  rtcp_cc_metric m;
  usz            off = 0;
  u32            rts = 0;
  CHECK(rtcp_cc_time(&p, &rts) == 1 && rts == 0x12345678);
  CHECK(rtcp_cc_next(&p, &off, &b) == 1);
  CHECK(b.ssrc == 0x01020304 && b.begin == 65534 && b.metrics.n == 6);
  CHECK(rtcp_cc_get(&b, 0, &m) && m.received && m.ecn == 0 && m.ato == 512);
  CHECK(rtcp_cc_get(&b, 2, &m) && m.received && m.ecn == 3 && m.ato == 0);
  CHECK(rtcp_cc_next(&p, &off, &b) == 1);
  CHECK(rtcp_cc_get(&b, 1, &m) && m.ato == 0x1fff);
  CHECK(rtcp_cc_next(&p, &off, &b) == 0);
  off      = 0;
  p.body.n = 20; /* block 1 takes 16 and must leave 4 for the time */
  CHECK(rtcp_cc_next(&p, &off, &b) == 0 && off == 0);
  p.body.n = 24;
  CHECK(rtcp_cc_next(&p, &off, &b) == 1);
  p.body.n = 7;
  CHECK(rtcp_cc_time(&p, &rts) == 0);
  b.metrics = rtcpt_str("\x7f\xff", 2); /* R = 0: the rest is ignored */
  CHECK(rtcp_cc_get(&b, 0, &m) && m.received + m.ecn + m.ato == 0);
}

void test_rtcp(void) {
  test_rtcp_write_compound();
  test_rtcp_write_feedback();
  test_rtcp_read_compound();
  test_rtcp_read_feedback();
  test_rtcp_nack_bounds();
  test_rtcp_read_fir();
  test_rtcp_check();
  test_rtcp_padding_removed();
  test_rtcp_short_bodies();
  test_rtcp_ignored_parts();
  test_rtcp_nack_declared_length();
  test_rtcp_write_edges();
  test_rtcp_ccfb_write();
  test_rtcp_ccfb_ranges();
  test_rtcp_ccfb_read();
  test_rtcp_ccfb_split();
  test_rtcp_tcc_put();
  test_rtcp_tcc_get();
  test_rtcp_tcc_chunks();
  test_rtcp_tcc_firefox();
  test_rtcp_tcc_refused();
  test_rtcp_remb();
  test_rtcp_sdes_walk();
}
