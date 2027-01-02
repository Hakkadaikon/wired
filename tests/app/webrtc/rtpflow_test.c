#include "app/webrtc/rtp/rtpjb.h"
#include "app/webrtc/rtp/rtpnack.h"
#include "app/webrtc/rtp/rtprx.h"
#include "app/webrtc/rtp/rtptx.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"
#include "test.h"

/* One RTP stream in each direction: reception statistics, NACK timing,
 * numbering and resending, and the reorder buffer. */

static rtprx rtpft_rx;

static u32 rtpft_lcg;

static u32 rtpft_rnd(void) {
  rtpft_lcg = (rtpft_lcg * 1103515245u + 12345u) & 0x7fffffff;
  return rtpft_lcg >> 16;
}

/* Step i of a stream with loss, late packets and arrival jitter. */
static void rtpft_step(u32 i) {
  u32 r = rtpft_rnd();
  u32 k = i - (r % 10 == 1 ? 3 : 0);
  if (r % 10) {
    u64 now = 1000 + i * 33 + rtpft_rnd() % 20;
    rtprx_on_rtp(&rtpft_rx, now, (u16)(65400 + k), 0xfffff000u + k * 3000);
  }
}

/* 3550-063..067: the numbers the C code of RFC 3550 A.1, A.3 and A.8 gives
 * for the same input (transcribed to Python), across both wraps. */
static void test_rtprx_matches_rfc3550_code(void) {
  rtcp_rb rb;
  rtpft_lcg = 12345;
  rtprx_init(&rtpft_rx, 9, 90000);
  for (u32 i = 0; i <= 200; i++) {
    rtpft_step(i);
  }
  CHECK(rtprx_report(&rtpft_rx, 9000, &rb) == 1);
  CHECK(rb.ssrc == 9 && rb.max_seq == 0x10040);
  CHECK(rb.lost == 17 && rb.fraction == 21 && rb.jitter == 1229);
  for (u32 i = 201; i < 400; i++) {
    rtpft_step(i);
  }
  CHECK(rtprx_report(&rtpft_rx, 18000, &rb) == 1);
  CHECK(rb.max_seq == 0x10107 && rb.lost == 29);
  CHECK(rb.fraction == 15 && rb.jitter == 1924);
  CHECK(rtprx_report(&rtpft_rx, 18001, &rb) == 0); /* 3550-052 */
}

/* 3550-091, 092: a gap of 2999 counts, 3000 does not, and two in a row
 * there start over. */
static void test_rtprx_jumps(void) {
  rtcp_rb rb;
  rtprx_init(&rtpft_rx, 9, 48000);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 100, 0) == 1);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 100 + 2999, 0) == 1);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 3099 + 3000, 0) == 0);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 3099 - 99, 0) == 1); /* late */
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 3099 - 100, 0) == 0);
  CHECK(rtpft_rx.max == 3099 && rtpft_rx.received == 3);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 40000, 0) == 0);
  CHECK(rtprx_on_rtp(&rtpft_rx, 0, 40001, 0) == 1);
  CHECK(rtprx_report(&rtpft_rx, 0, &rb) == 1);
  CHECK(rb.max_seq == 40001 && rb.lost == 0);
}

/* 3550-063, 064: repeated packets make the loss negative, the fraction 0. */
static void test_rtprx_duplicates(void) {
  rtcp_rb rb;
  rtprx_init(&rtpft_rx, 9, 48000);
  for (usz i = 0; i < 3; i++) {
    CHECK(rtprx_on_rtp(&rtpft_rx, 0, 7, 0) == 1);
  }
  CHECK(rtprx_report(&rtpft_rx, 0, &rb) == 1);
  CHECK(rb.lost == -2 && rb.fraction == 0);
}

/* 3550-068..070: LSR and DLSR as in the example of 6.4.1 Figure 2. */
static void test_rtprx_lsr(void) {
  rtcp_rb rb;
  rtcp_sr sr = {9, 0xb44db70520000000, 0, 0, 0};
  rtprx_init(&rtpft_rx, 9, 48000);
  rtprx_on_rtp(&rtpft_rx, 0, 1, 0);
  CHECK(rtprx_report(&rtpft_rx, 5250, &rb) == 1);
  CHECK(rb.lsr == 0 && rb.dlsr == 0);
  rtprx_on_rtp(&rtpft_rx, 0, 2, 0);
  rtprx_on_sr(&rtpft_rx, 1000, &sr);
  CHECK(rtprx_report(&rtpft_rx, 6250, &rb) == 1);
  CHECK(rb.lsr == 0xb7052000 && rb.dlsr == 0x00054000);
}

static rtptx rtpft_tx;

/* 3550-071: that example's round trip is 6.125 s; an impossible one and
 * one without LSR leave the last value. */
static void test_rtptx_round_trip(void) {
  rtcp_rb rb = {9, 64, 3, 0, 0, 0xb7052000, 0x00054000};
  CHECK(rtptx_init(&rtpft_tx, 9, 90000) == 1);
  rtptx_on_rb(&rtpft_tx, 0x0000b71080000000, &rb);
  CHECK(rtpft_tx.rtt_ms == 6125);
  CHECK(rtpft_tx.fraction == 64 && rtpft_tx.lost == 3);
  rb.dlsr = 0x10000000;
  rtptx_on_rb(&rtpft_tx, 0x0000b71080000000, &rb);
  CHECK(rtpft_tx.rtt_ms == 6125);
  rb = (rtcp_rb){9, 0, 0, 0, 0, 0, 0};
  rtptx_on_rb(&rtpft_tx, 0x0000b71080000000, &rb);
  CHECK(rtpft_tx.rtt_ms == 6125 && rtpft_tx.fraction == 0);
}

/* 3550-008, 009, 060: numbers, timestamps and counts. */
static void test_rtptx_numbering(void) {
  rtp_hdr h = {0};
  rtcp_sr sr;
  u8      p[50];
  rtptx_init(&rtpft_tx, 9, 90000);
  CHECK(rtpft_tx.seq < 0x8000);
  CHECK(rtptx_sr(&rtpft_tx, 0, 0, &sr) == 0); /* nothing sent yet */
  rtpft_tx.seq = 65535;
  h.payload    = wired_span_of(p, 50);
  rtptx_next(&rtpft_tx, 1000, 3000, &h);
  u32 ts = h.ts;
  CHECK(h.seq == 65535 && h.ssrc == 9 && ts == 3000 + rtpft_tx.ts_off);
  h.payload.n = 7;
  rtptx_next(&rtpft_tx, 1033, 6000, &h);
  CHECK(h.seq == 0 && h.ts == ts + 3000);
  CHECK(rtptx_sr(&rtpft_tx, 1133, 77, &sr) == 1);
  CHECK(sr.ssrc == 9 && sr.ntp == 77);
  CHECK(sr.packets == 2 && sr.octets == 57);
  CHECK(sr.rtp_ts == h.ts + 9000); /* 3550-059: 100 ms at 90 kHz */
}

/* 3550-051: SR while data went out since the last but one report. */
static void test_rtptx_sr_or_rr(void) {
  rtp_hdr h = {0};
  rtcp_sr sr;
  rtptx_init(&rtpft_tx, 9, 48000);
  rtptx_next(&rtpft_tx, 0, 0, &h);
  CHECK(rtptx_sr(&rtpft_tx, 0, 0, &sr) == 1);
  CHECK(rtptx_sr(&rtpft_tx, 0, 0, &sr) == 1);
  CHECK(rtptx_sr(&rtpft_tx, 0, 0, &sr) == 0);
  rtptx_next(&rtpft_tx, 0, 0, &h);
  CHECK(rtptx_sr(&rtpft_tx, 0, 0, &sr) == 1);
}

static void test_rtptx_no_random(void) {
  rng_test_fail_after(0);
  CHECK(rtptx_init(&rtpft_tx, 9, 48000) == 0);
  rng_test_fail_after(-1);
}

/* 3550-058: 2001-09-09 01:46:40.123 UTC, computed with Python. */
static void test_rtcp_ntp(void) {
  CHECK(rtcp_ntp(0) == (u64)0x83aa7e80 << 32);
  CHECK(rtcp_ntp(1000000000123) == 0xbf4548801f7ced91);
}

static rtptx_slot rtpft_slots[8];

/* A packet that waits for its turn is not there for a NACK before it was
 * protected and sent, and its round trip starts then. */
static void test_rtptx_held(void) {
  rtptx_hist  h;
  rtptx_slot* s;
  rtptx_hist_init(&h, rtpft_slots, 8);
  CHECK(rtptx_hist_hold(&h, 3, wired_span_of((const u8*)"abc", 3), 2) == 1);
  CHECK(rtptx_hist_get(&h, 1000, 50, 3).n == 0);
  CHECK(rtptx_hist_take(&h, 11) == 0);
  s = rtptx_hist_take(&h, 3);
  CHECK(s && s->len == 3 && s->pay == 2 && s->data[0] == 'a');
  CHECK(rtptx_hist_take(&h, 3) == 0);
  CHECK(rtptx_hist_get(&h, 1050, 50, 3).n == 0); /* it was not protected */
  rtptx_hist_sealed(&h, s, 1000, 5);
  CHECK(h.credit == 5 && rtptx_hist_take(&h, 3) == 0);
  CHECK(rtptx_hist_get(&h, 1049, 50, 3).n == 0);
  CHECK(rtptx_hist_get(&h, 1050, 50, 3).n == 5);
}

/* Held, and sent at once. */
static void rtpft_keep(rtptx_hist* h, u64 now_ms, u16 seq, wired_span pkt) {
  if (rtptx_hist_hold(h, seq, pkt, 0)) {
    rtptx_slot* s = rtptx_hist_take(h, seq);
    CHECK(s != 0);
    rtptx_hist_sealed(h, s, now_ms, pkt.n);
  }
}

/* 4585-040, 8834-041 */
static void test_rtptx_history(void) {
  rtptx_hist h;
  wired_span got;
  u8         big[RTP_PKT_MAX + 1] = {0};
  rtptx_hist_init(&h, rtpft_slots, 8);
  CHECK(rtptx_hist_get(&h, 0, 0, 0).n == 0);
  rtpft_keep(&h, 100, 65535, wired_span_of((const u8*)"abc", 3));
  rtpft_keep(&h, 100, 0, wired_span_of((const u8*)"de", 2));
  rtpft_keep(&h, 100, 1, wired_span_of((const u8*)"ghi", 3));
  CHECK(rtptx_hist_get(&h, 149, 50, 65535).n == 0); /* just sent */
  got = rtptx_hist_get(&h, 150, 50, 65535);
  CHECK(bytes_span_eq(got, wired_span_of((const u8*)"abc", 3)));
  CHECK(rtptx_hist_get(&h, 199, 50, 65535).n == 0); /* just sent again */
  CHECK(rtptx_hist_get(&h, 200, 50, 65535).n == 3);
  CHECK(rtptx_hist_get(&h, 200, 50, 65527).n == 0); /* same slot */
  rtpft_keep(&h, 200, 8, wired_span_of((const u8*)"f", 1));
  CHECK(rtptx_hist_get(&h, 300, 50, 0).n == 0); /* overwritten */
  rtpft_keep(&h, 200, 8, wired_span_of(big, sizeof big));
  CHECK(rtptx_hist_get(&h, 300, 50, 8).n == 0);
  rtpft_keep(&h, 200, 8, wired_span_of(big, RTP_PKT_MAX));
  CHECK(rtptx_hist_get(&h, 300, 50, 8).n == RTP_PKT_MAX);
}

/* GHSA-2vwr-58qv-f67x: the same number asked for in every millisecond, by a
 * peer whose reports claim a round trip of 0. */
static void test_rtptx_nack_flood(void) {
  rtptx_hist h;
  u8         pkt[1000] = {0};
  usz        given     = 0;
  rtptx_hist_init(&h, rtpft_slots, 8);
  for (u16 seq = 0; seq < 8; seq++) { /* credit for 8 */
    rtpft_keep(&h, 0, seq, wired_span_of(pkt, sizeof pkt));
  }
  CHECK(rtptx_hist_get(&h, RTPTX_RESEND_MIN_MS - 1, 0, 3).n == 0);
  CHECK(rtptx_hist_get(&h, RTPTX_RESEND_MIN_MS, 0, 3).n == 1000);
  CHECK(rtptx_hist_get(&h, RTPTX_RESEND_MIN_MS, 0, 3).n == 0);
  for (u64 now = 0; now < 1000; now++) {
    given += rtptx_hist_get(&h, now + 21, 0, (u16)(now % 8)).n;
  }
  CHECK(given == 7000); /* never more than was sent first */
  for (usz i = 0; i < 20; i++) {
    rtpft_keep(&h, 2000, 1, wired_span_of(pkt, sizeof pkt));
  }
  given = 0;
  for (u64 now = 2000; now < 9000; now++) {
    given += rtptx_hist_get(&h, now, 0, 1).n;
  }
  CHECK(given == RTPTX_RESENDS * 1000);
  for (usz i = 0; i < 1000; i++) {
    rtpft_keep(&h, 9000, 1, wired_span_of(pkt, sizeof pkt));
  }
  CHECK(h.credit == RTPTX_CREDIT_MAX);
}

static rtpnack rtpft_nk;
static u16     rtpft_seq[RTPNACK_MAX];

static usz rtpft_due(u64 now, u32 rtt) {
  return rtpnack_due(&rtpft_nk, now, rtt, rtpft_seq, RTPNACK_MAX);
}

static void test_rtpnack_gap(void) {
  rtpnack_init(&rtpft_nk);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 65533) == 1);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 65534) == 1);
  CHECK(rtpft_due(1000, 0) == 0);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 2) == 1); /* 65535, 0, 1 missing */
  CHECK(rtpft_due(RTPNACK_REORDER_MS - 1, 0) == 0);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 5, 0) == 1); /* only late */
  CHECK(rtpft_due(RTPNACK_REORDER_MS, 50) == 2);
  CHECK(rtpft_seq[0] == 65535 && rtpft_seq[1] == 1);
  CHECK(rtpft_due(RTPNACK_REORDER_MS + 49, 50) == 0);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 30, 65535) == 1);
  CHECK(rtpft_due(RTPNACK_REORDER_MS + 50, 50) == 1 && rtpft_seq[0] == 1);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 90, 1) == 1);
  CHECK(rtpft_due(1000, 50) == 0);
}

static void test_rtpnack_limits(void) {
  usz asked = 0;
  rtpnack_init(&rtpft_nk);
  rtpnack_on_rtp(&rtpft_nk, 0, 0);
  rtpnack_on_rtp(&rtpft_nk, 0, 2);
  for (u64 now = 0; now < 1000; now++) {
    asked += rtpft_due(now, 0);
  }
  CHECK(asked == RTPNACK_TRIES && rtpft_nk.n == 0);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 3 + RTPNACK_MAX) == 1);
  CHECK(rtpft_nk.n == RTPNACK_MAX);
  CHECK(rtpnack_due(&rtpft_nk, 100, 0, rtpft_seq, 5) == 5);
  CHECK(rtpft_seq[4] == 7);
  CHECK(rtpnack_due(&rtpft_nk, 100, 0, rtpft_seq, 1) == 1);
  CHECK(rtpft_seq[0] == 8);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 5 + RTPNACK_MAX) == 0); /* one more */
  CHECK(rtpft_nk.n == 0);
  CHECK(rtpnack_on_rtp(&rtpft_nk, 0, 6 + RTPNACK_MAX) == 1);
}

static rtpjb      rtpft_jb;
static rtpjb_slot rtpft_jbs[16];
static u16        rtpft_got[64];
static int        rtpft_gaps[64];
static usz        rtpft_n;

static void rtpft_out(void* ctx, const rtp_hdr* h, int gap) {
  CHECK(ctx == &rtpft_jb && h->payload.n == 2);
  CHECK(h->payload.p[0] == (u8)h->seq);
  rtpft_gaps[rtpft_n]  = gap;
  rtpft_got[rtpft_n++] = h->seq;
}

static const rtpjb_sink rtpft_sink = {&rtpft_jb, rtpft_out};

static void rtpft_push(u64 now, u16 seq) {
  u8         buf[14], pay[2] = {(u8)seq, 0};
  wired_obuf out = obuf_of(buf, sizeof buf);
  rtp_hdr    h   = {0};
  h.seq          = seq;
  h.payload      = wired_span_of(pay, 2);
  rtp_write(&h, &out);
  rtpjb_push(&rtpft_jb, now, wired_span_of(buf, out.len), &rtpft_sink);
}

static void rtpft_jb_reset(void) {
  rtpjb_init(&rtpft_jb, rtpft_jbs, 16, 100);
  rtpft_n = 0;
}

/* The packets handed on so far are first, first + 1, ... without a gap. */
static int rtpft_run(u16 first, usz n) {
  int ok = rtpft_n == n;
  for (usz i = 0; i < rtpft_n; i++) {
    ok = ok && rtpft_got[i] == (u16)(first + i) && !rtpft_gaps[i];
  }
  return ok;
}

/* 7587-006 and RFC 3550 5.1: in order, each once, across the wrap. */
static void test_rtpjb_reorders(void) {
  rtpft_jb_reset();
  rtpft_push(0, 65534);
  rtpft_push(0, 1);
  rtpft_push(0, 0);
  rtpft_push(0, 1);
  CHECK(rtpft_run(65534, 1));
  rtpft_push(0, 65535);
  CHECK(rtpft_run(65534, 4));
  rtpft_push(0, 65534);
  rtpft_push(0, 1);
  CHECK(rtpft_run(65534, 4) && rtpft_jb.held == 0);
  rtpjb_push(&rtpft_jb, 0, wired_span_of(rtpft_jbs[0].data, 5), &rtpft_sink);
  CHECK(rtpft_n == 4);
}

static void test_rtpjb_gives_up(void) {
  rtpft_jb_reset();
  rtpft_push(0, 10);
  rtpft_push(50, 12);
  rtpft_push(60, 13);
  rtpft_push(70, 15);
  rtpjb_tick(&rtpft_jb, 149, &rtpft_sink);
  CHECK(rtpft_n == 1);
  rtpjb_tick(&rtpft_jb, 150, &rtpft_sink);
  CHECK(rtpft_n == 3 && rtpft_got[1] == 12 && rtpft_gaps[1] == 1);
  CHECK(rtpft_got[2] == 13 && rtpft_gaps[2] == 0);
  rtpft_push(151, 11); /* given up already */
  CHECK(rtpft_n == 3);
  rtpjb_tick(&rtpft_jb, 170, &rtpft_sink);
  CHECK(rtpft_n == 4 && rtpft_got[3] == 15 && rtpft_gaps[3] == 1);
}

/* More than n numbers ahead: the waiting ones go on first. */
static void test_rtpjb_overflow(void) {
  rtpft_jb_reset();
  rtpft_push(0, 0);
  rtpft_push(0, 2);
  rtpft_push(0, 16); /* the last number with a slot */
  CHECK(rtpft_n == 1 && rtpft_jb.held == 2);
  rtpft_push(0, 17);
  CHECK(rtpft_n == 2 && rtpft_got[1] == 2 && rtpft_gaps[1] == 1);
  CHECK(rtpft_jb.held == 2);
  rtpft_push(0, 5000);
  CHECK(rtpft_n == 5 && rtpft_got[2] == 16 && rtpft_gaps[2] == 1);
  CHECK(rtpft_got[3] == 17 && rtpft_gaps[3] == 0);
  CHECK(rtpft_got[4] == 5000 && rtpft_gaps[4] == 1);
  rtpft_push(0, 5001);
  CHECK(rtpft_n == 6 && rtpft_gaps[5] == 0);
}

/* A datagram may be longer than a slot: it is not kept. */
static void test_rtpjb_packet_past_a_slot(void) {
  static u8 pkt[RTP_PKT_MAX + 1] = {0x80, 96, 0, 5};
  rtpft_jb_reset();
  rtpft_push(0, 0);
  rtpjb_push(&rtpft_jb, 0, wired_span_of(pkt, sizeof pkt), &rtpft_sink);
  CHECK(rtpft_n == 1 && rtpft_jb.held == 0);
  rtpjb_push(&rtpft_jb, 0, wired_span_of(pkt, RTP_PKT_MAX), &rtpft_sink);
  CHECK(rtpft_n == 1 && rtpft_jb.held == 1);
}

void test_rtpflow(void) {
  test_rtptx_held();
  test_rtprx_matches_rfc3550_code();
  test_rtprx_jumps();
  test_rtprx_duplicates();
  test_rtprx_lsr();
  test_rtptx_round_trip();
  test_rtptx_numbering();
  test_rtptx_sr_or_rr();
  test_rtptx_no_random();
  test_rtcp_ntp();
  test_rtptx_history();
  test_rtptx_nack_flood();
  test_rtpnack_gap();
  test_rtpnack_limits();
  test_rtpjb_reorders();
  test_rtpjb_gives_up();
  test_rtpjb_overflow();
  test_rtpjb_packet_past_a_slot();
}
