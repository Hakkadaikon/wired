#include <string.h>

#include "app/webrtc/peer/rtcpeer_impl.h"
#include "app/webrtc/rtcpeer_fixture.h"
#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "app/webrtc/rtp/rtcp_tcc.h"

/* Rate control of a peer: what it sends, leaves out and tells. Sections of
 * rtcpet_all: 1, 2 video both ways, 3 audio and 4 video to the browser. */

static rtcpeer* ccpt_p(void) { return rtcpet_slot(&rtcpet_b1); }

/* Up, and nothing is known of the path: 1.168 Mbit/s. */
static void ccpt_up(void) {
  rtcpet_up(rtcpet_all);
  rcrate_init(&ccpt_p()->cc.rate);
  rtcpeer_cc_start(ccpt_p());
}

/* The first packet of a VP8 frame of n octets, 320 x 240 when key. */
static int ccpt_start(usz m, int key, usz n) {
  static u8 b[WIRED_RTC_PAYLOAD_MAX];
  const u8  h[] = {0x10, key ? 0x10 : 0x11, 0, 0, 0x9d, 1, 0x2a, 64, 1, 240, 0};
  bytes_memcpy(b, h, sizeof h);
  return wired_rtc_send_rtp(&rtcpet_r, 0, m, 0, 0, wired_span_of(b, n));
}

static int ccpt_more(usz m) {
  static const u8 b[WIRED_RTC_PAYLOAD_MAX];
  return wired_rtc_send_rtp(&rtcpet_r, 0, m, 0, 0, wired_span_of(b, sizeof b));
}

static void ccpt_tick(u64 ms) { wired_rtc_tick(&rtcpet_r, rtcpet_now += ms); }

static void ccpt_ticks(int n) {
  for (int i = 0; i < n; i++) {
    ccpt_tick(20);
  }
}

static void ccpt_rtcp(wired_obuf* o) { rtcpet_rtcp(&rtcpet_b1, o); }

/* A report: lost in all, and the highest number. */
static void ccpt_rr(usz m, i32 lost, u32 max_seq) {
  u8         buf[100];
  wired_obuf o  = obuf_of(buf, sizeof buf);
  rtcp_rb    rb = {
      .ssrc = ccpt_p()->g.tx[m].rtp.ssrc, .lost = lost, .max_seq = max_seq};
  CHECK(rtcp_put_rr(&o, 1000, &rb, 1));
  ccpt_rtcp(&o);
}

static u16 ccpt_last(usz m) { return (u16)(ccpt_p()->g.tx[m].rtp.seq - 1); }

/* ---- pacing ---- */

/* RFC 5104 5: "packets that form the decoder refresh point have to be paced".
 * The start rate is 1.168 Mbit/s. Voice passes the video that waits. */
static void test_rtcpeer_cc_paces(void) {
  usz n;
  ccpt_up();
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 29; i++) {
    CHECK(ccpt_more(4));
  }
  n = rtcpet_out_n;
  CHECK(n >= 4 && n <= 6); /* 40 ms of it */
  rtcpet_now += 1;
  CHECK(rtcpet_sends(&rtcpet_b1, "x") && rtcpet_out_n == n + 1);
  CHECK(rtcpet_out[n].n < 100);
  ccpt_tick(19);
  ccpt_ticks(4);
  CHECK(rtcpet_out_n > n + 9 && rtcpet_out_n < n + 16);
  ccpt_ticks(10);
  CHECK(rtcpet_out_n >= 31);
}

/* RFC 5348 4.6: whatever the pause, what goes out at once is a round trip's
 * worth, and a tick's where that is longer (8.3). */
static void test_rtcpeer_cc_burst(void) {
  static const u32 rtt[] = {1, 20, 30, 400}, ms[] = {20, 20, 30, 40};
  for (usz i = 0; i < 4; i++) {
    ccpt_up();
    ccpt_p()->cc.rate.rtt_ms = rtt[i];
    for (int cut = 0; cut < 2; cut++) {
      ccpt_p()->cc.tx[4].cut = (u8)cut;
      ccpt_ticks(100);
      CHECK(ccpt_start(4, 1, 500));
      CHECK(ccpt_p()->cc.tokens <= 1168000ll * ms[i]);
      CHECK(ccpt_p()->cc.tokens + 570 * 8000 >= 1168000ll * ms[i]);
      rtcpet_drop();
    }
  }
}

/* A host that runs the ticks 80 ms apart still sends at the rate. */
static void test_rtcpeer_cc_coarse(void) {
  ccpt_up();
  ccpt_p()->cc.rate.rtt_ms = 1;
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 69; i++) { /* 560 ms */
    CHECK(ccpt_more(4));
  }
  for (int i = 0; i < 8; i++) {
    ccpt_tick(80);
  }
  CHECK(!ccpt_p()->cc.tx[4].q_n);
}

/* An SR tells what was sent, not what waits (RFC 3550 6.4.1). */
static void test_rtcpeer_cc_sr_counts(void) {
  rtcp_sr sr;
  ccpt_up();
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 9; i++) {
    CHECK(ccpt_more(4));
  }
  CHECK(rtptx_sr(&ccpt_p()->g.tx[4].rtp, rtcpet_now, 0, &sr));
  CHECK(sr.packets == 10 && sr.octets == 11440);
  rtcpeer_cc_unsent(ccpt_p(), 4, &sr);
  CHECK(sr.packets == rtcpet_out_n && sr.octets == 1144 * rtcpet_out_n);
}

/* A packet that waits cannot be missed: a NACK brings nothing. */
static void test_rtcpeer_cc_nack_waiting(void) {
  u8         buf[60];
  wired_obuf o = obuf_of(buf, sizeof buf);
  u16        seq;
  ccpt_up();
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 9; i++) {
    CHECK(ccpt_more(4));
  }
  seq = ccpt_last(4);
  rtcpet_drop();
  CHECK(rtcp_put_nack(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc, &seq, 1));
  ccpt_rtcp(&o);
  CHECK(rtcpet_out_n == 0);
}

/* ---- leaving out ---- */

/* More than a second waits: the next frame and all after it is left out, up
 * to a key frame, without a hole in the numbers; that one is asked for when
 * the rest of a second is over, and none before (RFC 4585 6.3.1). */
static void test_rtcpeer_cc_cuts(void) {
  u16 seq;
  int n = 0;
  ccpt_up();
  CHECK(wired_rtc_wants_video(&rtcpet_r, 0, 4));
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 250 && ccpt_more(4); i++) {
    n++;
  }
  CHECK(n > 120); /* one frame is not cut in two by its own length */
  seq = ccpt_last(4);
  CHECK(!ccpt_start(4, 0, 1000) && !ccpt_more(4));
  CHECK(!ccpt_start(4, 1, 1000) && !wired_rtc_wants_video(&rtcpet_r, 0, 4));
  wired_rtc_skip_seq(&rtcpet_r, 0, 4);
  CHECK(ccpt_last(4) == seq);
  CHECK(rtcpet_sends(&rtcpet_b1, "voice") == 1);
  rtcpet_a.keyreqs = 0;
  ccpt_tick(990);
  CHECK(rtcpet_a.keyreqs == 0);
  for (int i = 0; i < 200; i++) {
    ccpt_tick(20);
    rtcpet_drop();
  }
  CHECK(rtcpet_a.keyreqs >= 1 && rtcpet_a.m == 4);
  CHECK(!ccpt_start(4, 0, 1000) && wired_rtc_wants_video(&rtcpet_r, 0, 4));
  CHECK(ccpt_start(4, 1, 1000) && ccpt_last(4) == (u16)(seq + 1));
  CHECK(ccpt_start(4, 0, 1000));
}

/* Only the section with the most waiting octets is cut. */
static void test_rtcpeer_cc_cuts_largest(void) {
  ccpt_up();
  CHECK(ccpt_start(1, 1, 1144) && ccpt_start(4, 1, 1144));
  for (int i = 0; i < 170; i++) {
    CHECK(ccpt_more(4));
  }
  CHECK(ccpt_start(1, 0, 500) && !ccpt_start(4, 0, 500));
}

/* ---- limits of the offer ---- */

/* b=TIAS and b=AS (RFC 3264 6.1, RFC 8834 7.1): on average, in one section. */
static void test_rtcpeer_cc_max_bps(void) {
  int voice = 0, video = 0;
  ccpt_up();
  ccpt_p()->g.line[3].max_bps = 16000;
  ccpt_p()->g.line[4].max_bps = 100000;
  for (int i = 0; i < 1000; i++) { /* 10 s */
    static const u8 b[100];
    voice += wired_rtc_send_rtp(&rtcpet_r, 0, 3, 0, 0, wired_span_of(b, 100));
    video += ccpt_start(4, 1, 970);
    ccpt_tick(10);
    rtcpet_drop();
  }
  CHECK(voice >= 150 && voice <= 180); /* 130 octets each */
  CHECK(video >= 20 && video <= 140);  /* 1000 octets each, and the rests */
}

/* maxaveragebitrate (RFC 7587 7.1), and b=CT over all sections. */
static void test_rtcpeer_cc_other_limits(void) {
  rtcpeer_line l = {.max_bps = RTCSDP_BW_NONE};
  CHECK(rtcpeer_cc_max(&l) == RTCSDP_BW_NONE);
  l.opus_bps = 20000;
  CHECK(rtcpeer_cc_max(&l) == 20000);
  l.max_bps = 0;
  CHECK(rtcpeer_cc_max(&l) == 0);
  ccpt_up();
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == 1168);
  ccpt_p()->g.ct_bps = 300000;
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == 300);
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 1) == 0);
}

/* maxaveragebitrate is the rate of Opus itself (RFC 7587 3.1.1, 6.1): at the
 * least value a stream of that rate passes whole, and twice as much does
 * not. */
static void test_rtcpeer_cc_opus_least(void) {
  static const u8 b[30];
  for (int twice = 0; twice < 2; twice++) {
    int n = 0;
    ccpt_up();
    ccpt_p()->g.line[3].opus_bps = 6000;
    for (int i = 0; i < 500; i++) { /* 10 s of 20 ms */
      ccpt_tick(20);
      n += wired_rtc_send_rtp(
          &rtcpet_r, 0, 3, 0, 0, wired_span_of(b, twice ? 30 : 15));
      rtcpet_drop();
    }
    CHECK(twice ? n >= 250 && n <= 300 : n == 500);
  }
}

/* RFC 7741 6.1: frames over max-fs, and more of them than max-fr. */
static void test_rtcpeer_cc_max_frames(void) {
  int n = 0;
  ccpt_up();
  ccpt_p()->g.line[4].max_fs = 299;
  CHECK(!ccpt_start(4, 1, 100)); /* 20 * 15 */
  ccpt_up();
  ccpt_p()->g.line[4].max_fs = 300;
  ccpt_p()->g.line[4].max_fr = 10;
  for (int i = 0; i < 300; i++) { /* 10 s of 30 per second */
    n += ccpt_start(4, 1, 100);
    ccpt_tick(33);
    rtcpet_drop();
  }
  CHECK(n >= 20 && n <= 120);
}

/* ---- the circuit breaker ---- */

/* Video waits: 120 packets, far more than go out in a tick. */
static void ccpt_fill_up(void) {
  CHECK(ccpt_start(4, 1, 1144));
  for (int i = 0; i < 119; i++) {
    CHECK(ccpt_more(4));
  }
  CHECK(ccpt_p()->cc.tx[4].q_n > 100);
}

/* The next packet takes the number after the last one that left, and the SR
 * counts only what did. */
static void ccpt_no_gap(u32 left) {
  rtcp_sr sr = {0};
  CHECK(ccpt_start(4, 1, 500));
  ccpt_ticks(2);
  rtcpet_pump(&rtcpet_b1);
  CHECK((u32)rtcpet_b1.rtp_n == left + 1);
  CHECK(rtcpet_b1.rtp.seq == ccpt_last(4));
  CHECK(rtptx_sr(&ccpt_p()->g.tx[4].rtp, rtcpet_now, 0, &sr));
  CHECK(sr.packets == left + 1 && sr.octets == left * 1144 + 500);
}

/* RFC 8083 4.5: "the sender MUST cease transmission", also of video that was
 * taken before. */
static void test_rtcpeer_cc_stop_holds_queue(void) {
  u32 left;
  u16 first;
  ccpt_up();
  first = (u16)(ccpt_last(4) + 1);
  ccpt_fill_up();
  left                       = ccpt_p()->cc.tx[4].sent;
  ccpt_p()->cc.tx[4].stop_ms = rtcpet_now + 400;
  ccpt_ticks(19);
  CHECK(ccpt_p()->cc.tx[4].sent == left && !ccpt_p()->cc.tx[4].q_n);
  CHECK(ccpt_last(4) == (u16)(first + left - 1));
  ccpt_ticks(50);
  ccpt_no_gap(left);
}

/* The rate falls to a tenth: what waits would leave 10 s late. It is dropped,
 * and a key frame is taken a second later. */
static void test_rtcpeer_cc_rate_falls(void) {
  u32 left;
  ccpt_up();
  ccpt_fill_up();
  left = ccpt_p()->cc.tx[4].sent;
  ccpt_tick(20);
  CHECK(ccpt_p()->cc.tx[4].sent > left && ccpt_p()->cc.tx[4].q_n);
  left               = ccpt_p()->cc.tx[4].sent;
  ccpt_p()->g.ct_bps = 116800;
  ccpt_tick(20);
  CHECK(ccpt_p()->cc.tx[4].sent <= left + 1 && !ccpt_p()->cc.tx[4].q_n);
  left = ccpt_p()->cc.tx[4].sent;
  CHECK(!ccpt_start(4, 0, 500));
  rtcpet_a.keyreqs = 0;
  ccpt_ticks(52);
  CHECK(rtcpet_a.keyreqs == 1 && ccpt_p()->cc.tx[4].sent == left);
  ccpt_no_gap(left);
}

/* A number that was left out among them goes, too. */
static void test_rtcpeer_cc_falls_over_skips(void) {
  ccpt_up();
  ccpt_fill_up();
  wired_rtc_skip_seq(&rtcpet_r, 0, 4);
  CHECK(ccpt_more(4) && ccpt_p()->cc.tx[4].skipped == 1);
  ccpt_p()->g.ct_bps = 116800;
  ccpt_tick(20);
  CHECK(!ccpt_p()->cc.tx[4].q_n && ccpt_p()->cc.tx[4].skipped == 0);
}

/* RFC 8083 4.1: nothing heard for 15 s stops RTP, and only that. */
static void test_rtcpeer_cc_rtcp_timeout(void) {
  ccpt_up();
  for (int i = 0; i < 149; i++) {
    CHECK(rtcpet_sends(&rtcpet_b1, "x"));
    ccpt_tick(100);
    rtcpet_drop();
  }
  ccpt_rr(3, 0, 1);
  for (int i = 0; i < 149; i++) {
    CHECK(rtcpet_sends(&rtcpet_b1, "x"));
    ccpt_tick(100);
    rtcpet_drop();
  }
  CHECK(rtcpet_r.counts.breakers == 0);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_b1.at);
  ccpt_tick(300);
  CHECK(rtcpet_r.counts.breakers == 1 && !rtcpet_sends(&rtcpet_b1, "x"));
}

/* 4.2: five reports without a new number for a section that sends. */
static void test_rtcpeer_cc_media_timeout(void) {
  ccpt_up();
  for (int i = 0; i < 6; i++) {
    CHECK(ccpt_start(4, 1, 100) && ccpt_start(1, 1, 100));
    ccpt_tick(1000);
    rtcpet_drop();
    ccpt_rr(4, 0, 1);
    ccpt_rr(1, 0, ccpt_last(1));
  }
  CHECK(rtcpet_r.counts.breakers == 1);
  CHECK(!ccpt_start(4, 1, 100) && ccpt_start(1, 1, 100));
}

/* 4.2, 4.5: a pause cancels it, and it lasts as long as it took: five
 * reports that come every four seconds. */
static void test_rtcpeer_cc_media_timeout_span(void) {
  u64 stop;
  ccpt_up();
  for (int i = 0; i < 11; i++) {
    if (i != 5) {
      CHECK(ccpt_start(4, 1, 100));
    }
    rtcpet_nominate(&rtcpet_b1, &rtcpet_b1.at);
    ccpt_tick(4000);
    rtcpet_drop();
    ccpt_rr(4, 0, 1);
    CHECK((rtcpet_r.counts.breakers == 1) == (i == 10));
  }
  stop = ccpt_p()->cc.tx[4].stop_ms;
  CHECK(stop == rtcpet_now + 20000 && !ccpt_start(4, 1, 100));
}

/* 5: feedback without a report shows that the way back works. */
static void test_rtcpeer_cc_heard_reduced(void) {
  ccpt_up();
  for (int i = 0; i < 20; i++) {
    u8         buf[60];
    wired_obuf o = obuf_of(buf, sizeof buf);
    CHECK(rtcpet_sends(&rtcpet_b1, "x"));
    CHECK(rtcp_put_pli(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc));
    ccpt_rtcp(&o);
    rtcpet_nominate(&rtcpet_b1, &rtcpet_b1.at);
    ccpt_tick(1000);
    rtcpet_drop();
  }
  CHECK(rtcpet_r.counts.breakers == 0 && rtcpet_sends(&rtcpet_b1, "x"));
}

/* ---- feedback ---- */

/* RFC 8888 3.1: numbers that were never sent, and streams nobody has, change
 * nothing; 5: no report for long halves the rate. */
static void test_rtcpeer_cc_ccfb(void) {
  static rtcp_cc_log l[2];
  u8                 buf[200];
  wired_obuf         o  = obuf_of(buf, sizeof buf);
  usz                at = 0;
  u32                kbps;
  ccpt_up();
  ccpt_p()->g.line[4].fb |= RTCSDP_FB_CCFB;
  CHECK(ccpt_start(4, 1, 1000));
  rtcp_cc_init(&l[0], ccpt_p()->g.tx[4].rtp.ssrc);
  rtcp_cc_init(&l[1], 77);
  rtcp_cc_on_rtp(&l[0], 500, ccpt_last(4), 0);
  rtcp_cc_on_rtp(&l[0], 500, (u16)(ccpt_last(4) + 5), 0);
  rtcp_cc_on_rtp(&l[1], 500, 1, 0);
  CHECK(rtcp_put_ccfb(&o, 1000, 510, rtcp_ntp(510), l, 2, &at));
  rtcpet_now += 50;
  ccpt_rtcp(&o);
  CHECK(ccpt_p()->cc.rate.fed);
  CHECK(rcsent_get(&ccpt_p()->cc.tx[4].log, ccpt_last(4))->state == RCSENT_GOT);
  CHECK(!rcsent_get(&ccpt_p()->cc.tx[4].log, (u16)(ccpt_last(4) + 5)));
  ccpt_p()->cc.rate.fb_n = 8; /* regular */
  kbps                   = wired_rtc_send_kbps(&rtcpet_r, 0);
  ccpt_tick(5000); /* nothing was sent that it could be about */
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == kbps);
  CHECK(ccpt_start(4, 0, 1000));
  ccpt_tick(400);
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == kbps);
  ccpt_tick(200);
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == kbps / 2);
}

/* Each packet of every section has the next transport-wide number, beside the
 * MID, and a report on it is used. */
static void test_rtcpeer_cc_tcc(void) {
  static rtcp_cc_log l;
  rtcpet_br*         b = &rtcpet_b1;
  u8                 buf[200], count = 0;
  wired_obuf         o = obuf_of(buf, sizeof buf);
  wired_span         mid;
  u16                wide;
  ccpt_up();
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].fb |= RTCSDP_FB_TCC;
    ccpt_p()->g.line[i].tcc_ext = 5;
  }
  CHECK(rtcpet_sends(b, "x"));
  rtcpet_pump(b);
  CHECK(rtcpeer_cc_tcc_of(&b->rtp, 5, &wide) && wide == 0);
  CHECK(ccpt_start(4, 1, 1144));
  CHECK(rtcpet_out[0].n <= WIRED_RTC_MTU);
  rtcpet_pump(b);
  CHECK(rtcpeer_cc_tcc_of(&b->rtp, 5, &wide) && wide == 1);
  CHECK(rtp_ext_find(&b->rtp, 4, &mid) && bytes_span_eq(mid, rtcpet_cs("4")));
  rtcp_cc_init(&l, 0);
  rtcp_cc_on_rtp(&l, 700, 1, 0);
  CHECK(rtcp_put_tcc(&o, 1000, 1, &l, &count));
  ccpt_rtcp(&o);
  CHECK(ccpt_p()->cc.rate.fed);
  CHECK(rcsent_get(&ccpt_p()->cc.tcc[0], 1)->state == RCSENT_GOT);
  CHECK(rcsent_get(&ccpt_p()->cc.tcc[0], 0)->state == RCSENT_AWAY);
}

/* Feedback that was not agreed on is passed over. */
static void test_rtcpeer_cc_not_agreed(void) {
  static rtcp_cc_log l;
  u8                 buf[200], count = 0;
  wired_obuf         o    = obuf_of(buf, sizeof buf);
  const u32          ssrc = 1;
  ccpt_up();
  rtcp_cc_init(&l, 0);
  rtcp_cc_on_rtp(&l, 700, 1, 0);
  CHECK(rtcp_put_tcc(&o, 1000, 1, &l, &count));
  CHECK(rtcp_put_remb(&o, 1000, 1000, &ssrc, 1));
  ccpt_rtcp(&o);
  CHECK(!ccpt_p()->cc.rate.fed && !ccpt_p()->cc.rate.remb_bps);
  CHECK(wired_rtc_send_kbps(&rtcpet_r, 0) == 1168);
}

/* ---- what the browser is told ---- */

/* The last RTCP packet to the browser that has feedback (pt, fmt). */
static int ccpt_told(u8 pt, u8 fmt, rtcp_pkt* k) {
  usz off = 0;
  rtcpet_pump(&rtcpet_b1);
  while (
      rtcp_next(wired_span_of(rtcpet_b1.rtcp_b, rtcpet_b1.rtcp_len), &off, k)) {
    if (k->pt == pt && k->count == fmt) {
      return 1;
    }
  }
  return 0;
}

/* wired_rtc_limit: at once, again each second, and once that it is over. */
static void test_rtcpeer_cc_limit(void) {
  rtcpet_br* b   = &rtcpet_b1;
  rtcp_pkt   k   = {0};
  rtp_hdr    h   = rtcpet_audio(b, 1, "v");
  u64        bps = 0;
  ccpt_up();
  CHECK(!wired_rtc_limit(&rtcpet_r, 0, 1, 500)); /* no goog-remb */
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].fb |= RTCSDP_FB_REMB;
  }
  CHECK(!wired_rtc_limit(&rtcpet_r, 0, 0, 500)); /* audio */
  CHECK(!wired_rtc_limit(&rtcpet_r, 0, 4, 500)); /* it sends none there */
  CHECK(!wired_rtc_limit(&rtcpet_r, 0, 99, 500));
  CHECK(wired_rtc_limit(&rtcpet_r, 0, 1, 500));
  h    = rtcpet_audio(b, 1, "v");
  h.pt = 96;
  rtcpet_feed(&b->at, rtcpet_rtp_dg(b, 1, h, 1));
  ccpt_tick(1000);
  CHECK(ccpt_told(RTCP_PT_PSFB, RTCP_FMT_AFB, &k) && rtcp_get_remb(&k, &bps));
  CHECK(bps == 564000);
  CHECK(wired_rtc_limit(&rtcpet_r, 0, 1, 0));
  ccpt_tick(1000);
  CHECK(ccpt_told(RTCP_PT_PSFB, RTCP_FMT_AFB, &k) && rtcp_get_remb(&k, &bps));
  CHECK(bps > 49000000);
}

/* RFC 8888 3.1: every stream that is received, at the time it came. */
static void test_rtcpeer_cc_reports_arrivals(void) {
  rtcpet_br*    b   = &rtcpet_b1;
  rtcp_pkt      k   = {0};
  usz           off = 0, n = 0;
  rtcp_cc_block bl;
  ccpt_up();
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].fb |= RTCSDP_FB_CCFB;
  }
  for (usz m = 0; m < 2; m++) {
    rtp_hdr h = rtcpet_audio(b, m, "v");
    h.pt      = m ? 96 : h.pt;
    rtcpet_feed(&b->at, rtcpet_rtp_dg(b, m, h, 1));
  }
  ccpt_tick(100);
  CHECK(ccpt_told(RTCP_PT_RTPFB, RTCP_FMT_CCFB, &k));
  while (rtcp_cc_next(&k, &off, &bl)) {
    rtcp_cc_metric x;
    CHECK(rtcp_cc_get(&bl, 0, &x) && x.received && x.ato == 102);
    n++;
  }
  CHECK(n == 2);
}

/* ---- bandwidth of RTCP ---- */

/* RFC 3556 2, RFC 4585 4.3: bit/s, over the sections; RFC 8834 4.1. */
static void test_rtcpeer_cc_rtcp_bw(void) {
  const rtcptm* t;
  ccpt_up();
  t = &ccpt_p()->g.tm;
  CHECK(t->tx_bw == 6250 && t->rx_bw == 18750 && t->rr_ms == 1000);
  for (usz i = 0; i < 5; i++) { /* 40 kbit/s each */
    ccpt_p()->g.line[i].rr_bps = 0;
  }
  rtcpeer_rtcp_lines(ccpt_p());
  CHECK(t->tx_bw == 25000 && t->rx_bw == 0);
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].rs_bps = 800;
    ccpt_p()->g.line[i].rr_bps = 1600;
    ccpt_p()->g.line[i].trr_ms = 2000 * i;
  }
  rtcpeer_rtcp_lines(ccpt_p());
  CHECK(t->tx_bw == 500 && t->rx_bw == 1000 && t->rr_ms == 4000);
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].rs_bps = 0xfffffffe;
  }
  rtcpeer_rtcp_lines(ccpt_p());
  CHECK(t->tx_bw == 125000); /* no more than that, whatever is asked */
  rtcpet_r.cfg.rtcp_pct    = 10;
  rtcpet_r.cfg.rtcp_tx_pct = 50;
  rtcpet_connect(&rtcpet_b2, "AV");
  t = &rtcpet_slot(&rtcpet_b2)->g.tm;
  CHECK(t->tx_bw == 25000 && t->rx_bw == 25000);
}

/* ---- who takes part ---- */

static void ccpt_bye(u32 ssrc) {
  u8         buf[100];
  wired_obuf o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_rr(&o, ssrc, 0, 0) && rtcp_put_bye(&o, &ssrc, 1));
  ccpt_rtcp(&o);
}

/* RFC 3550 6.3.4: gone from members and senders at once; 6.2.1: forgotten
 * when late packets are no more to be expected. */
static void test_rtcpeer_cc_bye(void) {
  rtcpet_br* b = &rtcpet_b1;
  ccpt_up();
  rtcpet_say(b, &b->at, "one");
  ccpt_tick(20);
  CHECK(ccpt_p()->g.tm.members == 2 && ccpt_p()->g.tm.senders == 1);
  ccpt_bye(1000);
  ccpt_tick(20);
  CHECK(ccpt_p()->g.tm.members == 1 && ccpt_p()->g.tm.senders == 0);
  CHECK(ccpt_p()->g.rx[0].live);
  rtcpet_say(b, &b->at, "late");
  CHECK(rtcpet_a.rtps == 2);
  ccpt_tick(20);
  CHECK(ccpt_p()->g.tm.senders == 0);
  ccpt_tick(2000);
  CHECK(!ccpt_p()->g.rx[0].live);
}

/* A browser that goes on after its BYE has joined again. */
static void test_rtcpeer_cc_bye_goes_on(void) {
  rtcpet_br* b = &rtcpet_b1;
  ccpt_up();
  rtcpet_say(b, &b->at, "one");
  ccpt_bye(1000);
  for (int i = 0; i < 30; i++) {
    ccpt_tick(100);
    rtcpet_say(b, &b->at, "more");
  }
  CHECK(rtcpet_a.rtps == 31 && ccpt_p()->g.rx[0].live);
  ccpt_tick(20);
  CHECK(ccpt_p()->g.tm.members == 2 && ccpt_p()->g.tm.senders == 1);
}

/* RFC 9143 9.2: an SDES item MID gives a source to its section; an SSRC of
 * ours, and a MID nobody has, change nothing. */
static void test_rtcpeer_cc_sdes_mid(void) {
  u8         buf[200];
  wired_obuf o = obuf_of(buf, sizeof buf);
  ccpt_up();
  CHECK(rtcp_put_rr(&o, 9, 0, 0));
  CHECK(rtcp_put_sdes(&o, 4001, rtcpet_cs("c"), rtcpet_cs("2")));
  CHECK(rtcp_put_sdes(&o, 4002, rtcpet_cs("c"), rtcpet_cs("7")));
  ccpt_rtcp(&o);
  CHECK(rtcpeer_rx_ssrc(ccpt_p(), 4001) == rtcpeer_rx_of(ccpt_p(), 2));
  CHECK(!rtcpeer_rx_ssrc(ccpt_p(), 4002));
  rtcpeer_named(ccpt_p(), ccpt_p()->g.tx[1].rtp.ssrc, rtcpet_cs("2"));
  CHECK(rtcpeer_rx_ssrc(ccpt_p(), 4001) == rtcpeer_rx_of(ccpt_p(), 2));
}

/* ---- counters ---- */

static void test_rtcpeer_cc_tally(void) {
  u8              buf[60];
  wired_obuf      o = obuf_of(buf, sizeof buf);
  wired_rtc_tally t;
  u16             seq;
  usz             peer;
  ccpt_up();
  peer = (usz)rtcpet_b1.peer;
  CHECK(ccpt_start(4, 1, 100));
  seq = ccpt_last(4);
  rtcpet_now += 50;
  CHECK(rtcp_put_nack(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc, &seq, 1));
  CHECK(rtcp_put_pli(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc));
  ccpt_rtcp(&o);
  ccpt_rr(4, 0, seq); /* it came the second time: 1 + 1 - 0 */
  wired_rtc_close(&rtcpet_r, peer);
  CHECK(wired_rtc_tally_of(&rtcpet_r, peer, 1, &t));
  CHECK(t.nack_in == 1 && t.pli_in == 1 && t.resent == 1 && t.lost == 1);
  CHECK(t.nack_out == 0 && t.pli_out == 0);
  CHECK(wired_rtc_tally_of(&rtcpet_r, peer, 0, &t) && t.nack_in == 0);
  CHECK(!wired_rtc_tally_of(&rtcpet_r, peer + WIRED_RTC_PEERS_MAX, 0, &t));
}

/* ---- which feedback ---- */

#define CCPT_CCFB "a=rtcp-fb:* ack ccfb\r\n"
#define CCPT_TCC                 \
  "a=rtcp-fb:* transport-cc\r\n" \
  "a=extmap:5 "                  \
  "http://www.ietf.org/id/"      \
  "draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n"

/* The offer gets more after each line key. */
static void ccpt_splice(const char* key, const char* more) {
  static char b[sizeof rtcpet_sdp];
  usz         n = 0;
  const char* p = rtcpet_sdp;
  for (const char* at; (at = strstr(p, key)) != 0; p = at + strlen(key)) {
    usz k = (usz)(at - p) + strlen(key);
    n += (usz)snprintf(b + n, sizeof b - n, "%.*s%s", (int)k, p, more);
  }
  n += (usz)snprintf(b + n, sizeof b - n, "%s", p);
  bytes_memcpy(rtcpet_sdp, b, n + 1);
}

static void ccpt_offer_new(void) {
  rtcpet_o.ver++;
  (void)rtcpet_offer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp);
}

static void ccpt_offer_send(void) {
  wired_obuf o = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  CHECK(wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, 0,
      wired_span_of((const u8*)rtcpet_sdp, strlen(rtcpet_sdp)), &o));
  rtcpet_ans[o.len] = 0;
}

/* The browser offers its sections again, each media section with more. */
static void ccpt_offer(const char* more) {
  ccpt_offer_new();
  ccpt_splice("a=rtcp-mux\r\n", more);
  ccpt_offer_send();
}

/* The five media sections of the answer have this feedback, or none does. */
static int ccpt_says(const char* fb) {
  int n = 0;
  while (rtcpet_attr(fb, n)) {
    n++;
  }
  CHECK(n == 0 || n == 5);
  return n == 5;
}

/* A packet of section 1 arrives. */
static void ccpt_hear(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h = rtcpet_audio(b, 1, "v");
  h.pt         = 96;
  rtcpet_feed(&b->at, rtcpet_rtp_dg(b, 1, h, 1));
}

/* What is new since the last look has a CCFB. */
static int ccpt_told_ccfb(rtcp_pkt* k) {
  rtcpet_b1.rtcp_len = 0;
  return ccpt_told(RTCP_PT_RTPFB, RTCP_FMT_CCFB, k);
}

/* RFC 8888 3: a stream whose block did not fit is gone before the next
 * report. The others are reported on all the same. */
static void test_rtcpeer_cc_report_rest_gone(void) {
  rtcp_pkt k = {0};
  ccpt_up();
  ccpt_offer(CCPT_CCFB);
  ccpt_hear();
  ccpt_p()->cc.rx_at = RTCPEER_CC_RX - 1;
  CHECK(!ccpt_p()->g.rx[RTCPEER_CC_RX - 1].live);
  for (int i = 0; i < 3; i++) {
    ccpt_tick(100);
    ccpt_hear();
  }
  CHECK(ccpt_told_ccfb(&k) && ccpt_p()->cc.rx_at == 0);
}

/* 20 ms of voice and of a video with 50 frames a second. */
static void ccpt_call(int key) {
  static const u8 b[100];
  ccpt_tick(20);
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 3, 0, 0, wired_span_of(b, 100)));
  CHECK(ccpt_start(4, key, 500));
  rtcpet_drop();
}

/* b=TIAS, maxaveragebitrate and max-fr (RFC 3890 6.2, RFC 7587 6.1, RFC 7741
 * 6.1) bind from the offer that brings them: what was sent before without a
 * limit, or under another one, does not count. */
static void test_rtcpeer_cc_limit_appears(void) {
  const rtcpeer_line* l;
  ccpt_up();
  for (int i = 0; i < 5000; i++) { /* 100 s */
    if (i % 250 == 0) {
      rtcpet_nominate(&rtcpet_b1, &rtcpet_b1.at);
      rtcpeer_cc_heard(ccpt_p());
    }
    ccpt_call(!i);
  }
  ccpt_offer_new();
  ccpt_splice("c=IN IP4 0.0.0.0\r\n", "b=TIAS:250000\r\n");
  ccpt_splice("opus/48000/2\r\n", "a=fmtp:111 maxaveragebitrate=64000\r\n");
  ccpt_splice("VP8/90000\r\n", "a=fmtp:96 max-fr=60;max-fs=3600\r\n");
  ccpt_offer_send();
  l = ccpt_p()->g.line;
  CHECK(l[3].opus_bps == 64000 && l[3].max_bps == 250000);
  CHECK(l[4].max_fr == 60 && l[4].max_bps == 250000);
  for (int i = 0; i < 100; i++) {
    ccpt_p()->g.line[3].opus_bps = i < 50 ? 64000 : 48000;
    ccpt_call(0);
  }
}

/* A report block that names an SR of ours. */
static void ccpt_rr_sr(const rtcp_sr* sr, u32 dlsr) {
  u8         buf[100];
  wired_obuf o  = obuf_of(buf, sizeof buf);
  rtcp_rb    rb = {
      .ssrc    = sr->ssrc,
      .max_seq = ccpt_last(4),
      .lsr     = (u32)(sr->ntp >> 16),
      .dlsr    = dlsr};
  CHECK(rtcp_put_rr(&o, 1000, &rb, 1));
  ccpt_rtcp(&o);
}

/* RFC 3550 6.4.1: 80 ms after the SR, of which the browser says it held it
 * 30: the round trip is 50 ms, for resends and for the rate. LSR is zero until
 * an SR came; such a block says nothing about it. */
static void test_rtcpeer_cc_rtt(void) {
  rtcp_pkt k  = {0};
  rtcp_sr  sr = {0};
  u64      at = 0;
  ccpt_up();
  CHECK(ccpt_start(4, 1, 100));
  rtcpet_b1.rtcp_len = 0;
  for (int i = 0; i < 500 && !rtcp_get_sr(&k, &sr); i++) {
    usz off = 0;
    ccpt_tick(20);
    at = rtcpet_now;
    rtcpet_pump(&rtcpet_b1);
    (void)rtcp_next(
        wired_span_of(rtcpet_b1.rtcp_b, rtcpet_b1.rtcp_len), &off, &k);
  }
  CHECK(sr.ssrc == ccpt_p()->g.tx[4].rtp.ssrc);
  CHECK(sr.ntp == rtcp_ntp(rtcpet_r.cfg.epoch_ms + at));
  rtcpet_now += 80;
  ccpt_rr_sr(&sr, 30 * 65536 / 1000);
  for (int i = 0; i < 2; i++) {
    u32 rtt = ccpt_p()->g.rtt_ms;
    CHECK(rtt >= 49 && rtt <= 51 && ccpt_p()->cc.rate.rtt_ms == rtt);
    ccpt_rr(4, 0, ccpt_last(4));
    ccpt_rr(3, 0, 1);
  }
}

/* RFC 8083 4.3: a video of small packets that loses half of them for ten
 * seconds, over a round trip of 300 ms, takes more than ten times what TCP
 * would. */
static void test_rtcpeer_cc_congested(void) {
  u32 sent = 0;
  ccpt_up();
  ccpt_p()->cc.rate.rtt_ms = 300;
  for (int i = 1; i <= 1500 && !rtcpet_r.counts.breakers; i++) { /* 15 s */
    ccpt_tick(10);
    sent += (u32)ccpt_start(4, i == 1, 100);
    rtcpet_drop();
    if (i % 100 == 0) {
      ccpt_rr(4, (i32)sent / 2, ccpt_last(4));
      CHECK(i >= 900 || !rtcpet_r.counts.breakers);
    }
  }
  CHECK(rtcpet_r.counts.breakers == 1 && rtcpeer_cc_stopped(ccpt_p(), 4));
  CHECK(!ccpt_start(4, 1, 100) && !rtcpeer_cc_stopped(ccpt_p(), 3));
}

/* RFC 8083 4.3: with 5% of a video lost for ten seconds over 300 ms, TCP
 * would get some 160 kbit/s. The rate stays below five times that, so the
 * video goes on. */
static void test_rtcpeer_cc_below_breaker(void) {
  rcrate* c    = &ccpt_p()->cc.rate;
  u32     sent = 0;
  ccpt_up();
  for (int i = 1; i <= 1200; i++) {
    c->rtt_ms   = 300;
    c->fed      = 1;
    c->fb_ms    = rtcpet_now;
    c->wait_ms  = 0;
    c->nada.bps = c->tfrc.bps = 3000000;
    ccpt_tick(10);
    sent += (u32)ccpt_start(4, i == 1, 1100);
    rtcpet_drop();
    if (i % 100 == 0) {
      ccpt_rr(4, (i32)sent / 20, ccpt_last(4));
    }
  }
  CHECK(rcrate_bps(c) > 700000 && rcrate_bps(c) < 900000);
  CHECK(rtcpet_r.counts.breakers == 0);
}

/* RFC 8888 6: the same mechanisms offered again, in another order, get the
 * same answer, and what runs goes on. */
static void test_rtcpeer_cc_same_again(void) {
  rtcp_pkt k = {0};
  ccpt_up();
  ccpt_offer(CCPT_TCC CCPT_CCFB);
  CHECK(ccpt_says("* ack ccfb") && !ccpt_says(" transport-cc"));
  ccpt_offer(CCPT_CCFB CCPT_TCC);
  CHECK(ccpt_says("* ack ccfb") && !ccpt_says(" transport-cc"));
  ccpt_hear();
  ccpt_tick(100);
  CHECK(ccpt_told_ccfb(&k));
  ccpt_offer(CCPT_TCC);
  CHECK(!ccpt_says("* ack ccfb") && ccpt_says(" transport-cc"));
  ccpt_offer(CCPT_TCC);
  CHECK(!ccpt_says("* ack ccfb") && ccpt_says(" transport-cc"));
}

/* RFC 8888 6: none without the agreement, also when there was one until an
 * offer that came after a packet and before the report on it. */
static void test_rtcpeer_cc_ccfb_unasked(void) {
  rtcp_pkt k = {0};
  ccpt_up();
  for (int asked = 0; asked < 2; asked++) {
    ccpt_offer(asked ? CCPT_CCFB : CCPT_TCC);
    ccpt_hear();
    ccpt_tick(100);
    CHECK(ccpt_told_ccfb(&k) == asked);
  }
  ccpt_hear();
  ccpt_offer(CCPT_TCC);
  for (int i = 0; i < 100; i++) {
    ccpt_hear();
    ccpt_tick(100);
    CHECK(!ccpt_told_ccfb(&k));
  }
}

/* RFC 8888 3.1: the socket tells us no ECN marks, so each says 00. */
static void test_rtcpeer_cc_ccfb_no_ecn(void) {
  rtcp_pkt       k   = {0};
  usz            off = 0, n = 0;
  rtcp_cc_block  bl;
  rtcp_cc_metric x;
  ccpt_up();
  ccpt_offer(CCPT_CCFB);
  for (int i = 0; i < 3; i++) {
    ccpt_hear();
  }
  ccpt_tick(100);
  CHECK(ccpt_told_ccfb(&k) && rtcp_cc_next(&k, &off, &bl));
  for (; rtcp_cc_get(&bl, n, &x); n++) {
    CHECK(x.received && x.ecn == 0);
  }
  CHECK(n == 3);
}

/* RFC 8888 3.1: a loss in it is not a request to send again. A NACK for the
 * same packet is. */
static void test_rtcpeer_cc_ccfb_no_resend(void) {
  static rtcp_cc_log l;
  u8                 buf[200];
  wired_obuf         o  = obuf_of(buf, sizeof buf);
  usz                at = 0;
  u16                seq;
  u32                ssrc;
  ccpt_up();
  ccpt_offer(CCPT_CCFB);
  CHECK(ccpt_start(4, 1, 100) && ccpt_start(4, 0, 100));
  CHECK(ccpt_start(4, 0, 100) && ccpt_start(4, 0, 100));
  ssrc = ccpt_p()->g.tx[4].rtp.ssrc;
  seq  = (u16)(ccpt_last(4) - 2);
  rtcpet_drop();
  rtcp_cc_init(&l, ssrc);
  rtcp_cc_on_rtp(&l, 500, (u16)(seq - 1), 0);
  rtcp_cc_on_rtp(&l, 500, (u16)(seq + 2), 0);
  CHECK(rtcp_put_ccfb(&o, 1000, 510, rtcp_ntp(510), &l, 1, &at));
  rtcpet_now += 50;
  ccpt_rtcp(&o);
  CHECK(rcsent_get(&ccpt_p()->cc.tx[4].log, seq)->state != RCSENT_AWAY);
  at = (usz)rtcpet_b1.rtp_n;
  ccpt_ticks(10);
  rtcpet_pump(&rtcpet_b1);
  CHECK((usz)rtcpet_b1.rtp_n == at);
  o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_nack(&o, 1000, ssrc, &seq, 1));
  ccpt_rtcp(&o);
  rtcpet_pump(&rtcpet_b1);
  CHECK((usz)rtcpet_b1.rtp_n == at + 1 && rtcpet_b1.rtp.seq == seq);
}

/* ---- what waits, over a change ---- */

/* What came of section 4: the browser's count of packets and octets. */
typedef struct {
  u32 n, octets;
  u8  has[65536];
  u16 len[65536];
  u32 tag[65536]; /* the end of each datagram: part of the SRTP tag */
} ccpt_got;

static ccpt_got ccpt_g;

/* The same packet again, octet for octet: SRTP drops it as a replay. */
static int ccpt_again(const rtcpet_dg* d) {
  u16 seq = be_get_be16(d->b + 2);
  return be_get_be32(d->b + 8) == ccpt_p()->g.tx[4].rtp.ssrc &&
         ccpt_g.has[seq] && ccpt_g.len[seq] == d->n &&
         ccpt_g.tag[seq] == be_get_be32(d->b + d->n - 4);
}

static void ccpt_note(const rtcpet_dg* d, const rtp_hdr* h) {
  CHECK(!ccpt_g.has[h->seq]);
  ccpt_g.has[h->seq] = 1;
  ccpt_g.len[h->seq] = (u16)d->n;
  ccpt_g.tag[h->seq] = be_get_be32(d->b + d->n - 4);
  ccpt_g.n++;
  ccpt_g.octets += (u32)h->payload.n;
}

static void ccpt_read_one(const rtcpet_dg* d) {
  rtcpet_br* b = &rtcpet_b1;
  int        n = b->rtp_n;
  rtcpet_read(b, wired_span_of(d->b, d->n));
  if (b->rtp_n != n && b->rtp.ssrc == ccpt_p()->g.tx[4].rtp.ssrc) {
    ccpt_note(d, &b->rtp);
  }
}

/* The browser reads all there is; every packet opens (RFC 3711 3.3). */
static void ccpt_read(void) {
  int was = rtcpet_b1.bad;
  for (usz i = 0; i < rtcpet_out_n; i++) {
    if (!ccpt_again(&rtcpet_out[i])) {
      ccpt_read_one(&rtcpet_out[i]);
    }
  }
  CHECK(rtcpet_b1.bad == was);
  rtcpet_drop();
}

static void ccpt_reads(int n) {
  for (int i = 0; i < n; i++) {
    ccpt_tick(20);
    ccpt_read();
  }
}

/* An SR of section 4 now is about what came (RFC 3550 6.4.1). */
static void ccpt_sr_true(void) {
  rtcp_sr sr = {0};
  ccpt_read();
  ccpt_p()->g.tx[4].rtp.reports = 0;
  CHECK(rtptx_sr(&ccpt_p()->g.tx[4].rtp, rtcpet_now, 0, &sr));
  rtcpeer_cc_unsent(ccpt_p(), 4, &sr);
  CHECK(sr.packets == ccpt_g.n && sr.octets == ccpt_g.octets);
}

/* Numbers from the first to the last one that came which did not. */
static u32 ccpt_missing(u16 first, u16 last) {
  u32 n = 0;
  for (u16 q = first; q != (u16)(last + 1); q++) {
    n += !ccpt_g.has[q];
  }
  return n;
}

static void ccpt_nack(u16 from, int n) {
  for (int i = 0; i < n; i++) {
    u8         buf[60];
    wired_obuf o   = obuf_of(buf, sizeof buf);
    u16        seq = (u16)(from + i);
    CHECK(rtcp_put_nack(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc, &seq, 1));
    ccpt_rtcp(&o);
    ccpt_read();
  }
}

/* A key frame of n packets for section 4; how many were taken. */
static int ccpt_key(int n) {
  int ok = ccpt_start(4, 1, 1144);
  while (--n > 0) {
    ok += ccpt_more(4);
  }
  ccpt_read();
  return ok;
}

static u16 ccpt_begin(void) {
  ccpt_up();
  bytes_memset(&ccpt_g, 0, sizeof ccpt_g);
  return (u16)(ccpt_last(4) + 1);
}

/* kinds, with NACK or without, and b= lines. */
static void ccpt_turn(const char* kinds, int nack, const char* b) {
  rtcpet_o.ver++;
  (void)rtcpet_offer(&rtcpet_b1, kinds, dtlsfx_cli_fp);
  for (char* p = rtcpet_sdp; !nack && (p = strstr(p, "96 nack\r\n")) != 0;
       p += 7) {
    p[6] = 'x';
  }
  ccpt_splice("c=IN IP4 0.0.0.0\r\n", b);
  ccpt_offer_send();
}

/* RFC 3711 3.3.1, 9.1: over an offer without NACK, a lower b=TIAS, and NACK
 * again, all that leaves is protected, under a number of its own. */
static void test_rtcpeer_cc_nack_comes_and_goes(void) {
  u16 first = ccpt_begin();
  CHECK(ccpt_key(40) == 40 && ccpt_p()->cc.tx[4].q_n >= 25);
  ccpt_turn(rtcpet_all, 0, "b=TIAS:12000\r\n");
  CHECK(ccpt_p()->cc.tx[4].q_n == 0);
  ccpt_sr_true();
  for (int i = 0; i < 3; i++) { /* the frame goes on */
    (void)ccpt_more(4);
  }
  for (int i = 0; i < 3; i++) {
    u16 last = ccpt_last(4);
    ccpt_reads(1);
    CHECK((u16)(ccpt_last(4) - last) < 0x8000); /* never back */
  }
  ccpt_turn(rtcpet_all, 1, "");
  (void)ccpt_key(20);
  ccpt_reads(5);
  ccpt_nack(first, 60);
  ccpt_reads(55);
  CHECK(ccpt_key(20) == 20);
  ccpt_reads(10);
  ccpt_nack(first, 60);
  ccpt_sr_true();
  CHECK(ccpt_missing(first, ccpt_last(4)) == 0);
}

/* RFC 3711 3.3.1: a number that SRTP does not take, as one that was used.
 * The packet does not leave, neither at first nor for a NACK, and no SR
 * counts it: with the memory and without. */
static void test_rtcpeer_cc_not_protected(void) {
  for (int nack = 0; nack < 2; nack++) {
    u16 first = ccpt_begin();
    ccpt_turn(rtcpet_all, nack, "");
    CHECK(ccpt_key(3) == 3);
    ccpt_reads(10);
    CHECK(ccpt_g.n == 3);
    ccpt_p()->g.tx[4].rtp.seq = first;
    CHECK(ccpt_start(4, 0, 500) == nack); /* taken, or refused at once */
    ccpt_reads(10);
    ccpt_nack(first, 1);
    CHECK(ccpt_g.n == 3 && ccpt_p()->cc.tx[4].sent == 3);
    CHECK(ccpt_p()->cc.tx[4].skipped == 1);
    ccpt_sr_true();
  }
}

/* RFC 3711 3.3.1: however many numbers are left out between packets that
 * wait, a receiver follows; what has no room in the memory is cut. */
static void test_rtcpeer_cc_waits_over_skips(void) {
  u16 first = ccpt_begin();
  CHECK(ccpt_key(30) == 30);
  for (int i = 0; i < 70; i++) {
    for (int k = 0; k < 511; k++) {
      wired_rtc_skip_seq(&rtcpet_r, 0, 4);
    }
    (void)ccpt_more(4);
  }
  ccpt_reads(60);
  ccpt_nack(first, 30);
  for (int i = 1; i <= 70; i++) {
    ccpt_nack((u16)(first + 29 + 512 * i), 1);
  }
  ccpt_sr_true();
  CHECK(ccpt_p()->cc.tx[4].cut);
}

/* Numbers that were left out take places in the memory, too: a packet does
 * not take that of one which waits. */
static void test_rtcpeer_cc_full_of_skips(void) {
  u16 first = ccpt_begin();
  int taken = ccpt_key(100);
  usz n     = ccpt_p()->g.tx[4].hist.n;
  CHECK(taken == 100 && n == 256);
  for (int i = 0; i < 180; i++) {
    wired_rtc_skip_seq(&rtcpet_r, 0, 4);
  }
  for (int i = 0; i < 60; i++) {
    taken += ccpt_more(4);
  }
  ccpt_reads(100);
  CHECK(taken < 160 && ccpt_p()->cc.tx[4].cut);
  CHECK(ccpt_g.n == (u32)taken && ccpt_missing(first, (u16)(first + 99)) == 0);
  ccpt_sr_true();
}

/* An offer that moves or resizes the memory drops what waits there, and the
 * video goes on with a key frame under the next number (RFC 3550 5.1). */
static void test_rtcpeer_cc_memory_moves(void) {
  /* fewer and more sections that send; the same share at another place; the
   * section stops and comes back */
  static const char* const t[] = {"AVjavd", "AjjavdVVV", "AVVajd"};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    u16 first = ccpt_begin();
    int taken;
    ccpt_turn("AVVavd", 1, "");
    taken = ccpt_key(40);
    CHECK(taken == 40 && ccpt_p()->cc.tx[4].q_n >= 25);
    ccpt_turn(t[i], 1, "");
    CHECK(ccpt_p()->cc.tx[4].q_n == 0 && ccpt_p()->cc.tx[4].cut);
    ccpt_sr_true();
    CHECK(ccpt_last(4) == (u16)(first + ccpt_g.n - 1));
    ccpt_reads(55);
    ccpt_turn(i == 2 ? "AVVavd" : t[i], 1, "");
    CHECK(ccpt_key(5) == 5);
    ccpt_reads(5);
    ccpt_sr_true();
    CHECK(ccpt_missing(first, ccpt_last(4)) == 0);
  }
}

/* Where nothing of it changes, all that waits arrives. */
static void test_rtcpeer_cc_memory_stays(void) {
  u16 first = ccpt_begin();
  CHECK(ccpt_key(40) == 40);
  ccpt_turn(rtcpet_all, 1, "");
  ccpt_reads(50);
  CHECK(ccpt_g.n == 40 && ccpt_missing(first, ccpt_last(4)) == 0);
  ccpt_sr_true();
}

/* The browser takes our SSRC for a stream of its own: the video gets another
 * one (RFC 3550 8.2). What waits belongs to the stream that ended: none of it
 * is left, and the new one has sent nothing. */
static void test_rtcpeer_cc_memory_of_another(void) {
  const rtcpeer_gen* g = &ccpt_p()->g;
  char               line[60];
  u32                was;
  (void)ccpt_begin();
  CHECK(ccpt_key(40) == 40 && ccpt_p()->cc.tx[4].q_n >= 25);
  was = g->tx[4].rtp.ssrc;
  ccpt_offer_new();
  (void)snprintf(line, sizeof line, "a=ssrc:%u cname:br\r\n", was);
  ccpt_splice("a=ssrc:1001 cname:br\r\n", line);
  ccpt_offer_send();
  CHECK(g->tx[4].rtp.ssrc != was);
  CHECK(!g->tx[4].rtp.packets && !g->tx[4].rtp.octets);
  for (usz i = 0; i < g->tx[4].hist.n; i++) {
    CHECK(g->tx[4].hist.slots[i].state == RTPTX_FREE);
  }
}

/* ---- the rest of it ---- */

/* RFC 7741 6.1: a source with twice max-fr gets all of max-fr. */
static void test_rtcpeer_cc_max_fr_whole(void) {
  int n = 0;
  ccpt_up();
  ccpt_p()->g.line[4].max_fr = 25;
  for (int i = 0; i < 500; i++) { /* 10 s */
    /* each frame refers to none: what is left out is not missed */
    ccpt_p()->cc.tx[4].cut = 0;
    n += ccpt_start(4, i == 0, 100);
    ccpt_tick(20);
    rtcpet_drop();
  }
  CHECK(n >= 250 && n <= 305); /* a second of it at once, and a tenth */
}

/* Under another limit the bucket is full: a burst of a second passes. */
static void test_rtcpeer_cc_limit_changes(void) {
  static const u8 b[100];
  int             n[2] = {0, 0};
  ccpt_up();
  for (int k = 0; k < 2; k++) {
    ccpt_p()->g.line[3].max_bps = k ? 52000 : 26000;
    for (int i = 0; i < 100; i++) { /* 130 octets each */
      n[k] +=
          wired_rtc_send_rtp(&rtcpet_r, 0, 3, 0, 0, wired_span_of(b, sizeof b));
      rtcpet_drop();
    }
  }
  CHECK(n[0] == 25 && n[1] == 50);
}

/* What was sent while there was no limit does not count against the same
 * limit, when it is back. */
static void test_rtcpeer_cc_limit_back(void) {
  static const u8 b[100];
  int             n = 0;
  ccpt_up();
  for (int k = 0; k < 3; k++) {
    ccpt_p()->g.line[3].max_bps = k == 1 ? RTCSDP_BW_NONE : 26000;
    n                           = 0;
    for (int i = 0; i < 100; i++) { /* 130 octets each */
      n +=
          wired_rtc_send_rtp(&rtcpet_r, 0, 3, 0, 0, wired_span_of(b, sizeof b));
      rtcpet_drop();
    }
    CHECK(n == (k == 1 ? 100 : 25));
  }
}

/* What is dropped gives its time back: what waits in another section is not
 * late because of it. */
static void test_rtcpeer_cc_shed_due(void) {
  ccpt_up();
  ccpt_fill_up();
  CHECK(ccpt_start(1, 1, 1144));
  for (int i = 0; i < 20; i++) {
    CHECK(ccpt_more(1));
  }
  ccpt_p()->cc.tx[4].stop_ms = rtcpet_now + 400;
  ccpt_tick(20);
  CHECK(!ccpt_p()->cc.tx[4].q_n && ccpt_p()->cc.tx[1].q_n);
  CHECK(
      ccpt_p()->cc.due_ms <=
      rtcpet_now + rtcpeer_cc_wait(ccpt_p()) + RTCPEER_CC_LATE_MS / 4);
}

/* The numbers that waited are free: a NACK for one that no packet took brings
 * nothing, and none is left in the memory. */
static void test_rtcpeer_cc_dropped_is_gone(void) {
  u16 left;
  ccpt_up();
  ccpt_fill_up();
  left                       = (u16)ccpt_p()->cc.tx[4].next;
  ccpt_p()->cc.tx[4].stop_ms = rtcpet_now + 10;
  rtcpeer_cc_shed(ccpt_p());
  CHECK(ccpt_last(4) == (u16)(left - 1));
  for (u16 i = 0; i < 100; i++) {
    CHECK(!rtptx_hist_take(&ccpt_p()->g.tx[4].hist, (u16)(left + i)));
  }
}

/* A queue that ran empty starts at the packet that waits next, not at the
 * numbers between. */
static void test_rtcpeer_cc_queue_starts_over(void) {
  ccpt_up();
  CHECK(ccpt_start(4, 1, 100));
  ccpt_ticks(3);
  CHECK(!ccpt_p()->cc.tx[4].q_n);
  for (int i = 0; i < 900; i++) {
    wired_rtc_skip_seq(&rtcpet_r, 0, 4);
  }
  for (int i = 0; i < 30; i++) {
    CHECK(ccpt_more(4));
  }
  CHECK(ccpt_p()->cc.tx[4].q_n && ccpt_p()->cc.tx[4].skipped == 900);
  ccpt_p()->cc.tx[4].stop_ms = rtcpet_now + 400;
  ccpt_tick(20);
  CHECK(ccpt_p()->cc.tx[4].skipped == 900);
}

static int ccpt_rembs(void) {
  rtcp_pkt k         = {0};
  u64      bps       = 0;
  rtcpet_b1.rtcp_len = 0;
  ccpt_hear();
  ccpt_tick(1000);
  return ccpt_told(RTCP_PT_PSFB, RTCP_FMT_AFB, &k) && rtcp_get_remb(&k, &bps) &&
         bps > 49000000;
}

/* The end of a limit is said three times, a second apart: one may be lost.
 * So is that of the next limit. */
static void test_rtcpeer_cc_limit_end(void) {
  ccpt_up();
  ccpt_p()->g.line[1].fb |= RTCSDP_FB_REMB;
  for (int k = 0; k < 2; k++) {
    int n = 0;
    CHECK(wired_rtc_limit(&rtcpet_r, 0, 1, 500));
    CHECK(!ccpt_rembs() && !ccpt_rembs());
    CHECK(wired_rtc_limit(&rtcpet_r, 0, 1, 0));
    for (int i = 0; i < 6; i++) {
      n += ccpt_rembs();
      CHECK(n == (i < 3 ? i + 1 : 3));
    }
    CHECK(ccpt_p()->cc.remb_ms == 0);
  }
}

/* ---- how much of the feedback is read ---- */

/* A transport-wide report of n numbers from seq on that all came, at a time
 * that is not told. */
static void ccpt_put_tcc(wired_obuf* o, u16 seq, u16 n) {
  u8 b[24] = {0x80 | RTCP_FMT_TCC, RTCP_PT_RTPFB, 0, 5};
  be_put_be32(b + 4, 1000);
  be_put_be16(b + 12, seq);
  be_put_be16(b + 14, n);
  be_put_be16(b + 20, (u16)(0x6000 | n));
  wired_obuf_put(o, wired_span_of(b, sizeof b));
}

/* The same in the form of RFC 8888 3.1, n even; metrics that all came. */
static void ccpt_put_ccfb(wired_obuf* o, u32 ssrc, u16 seq, u16 n) {
  u8 b[16 + 2 * 600 + 4] = {0x80 | RTCP_FMT_CCFB, RTCP_PT_RTPFB};
  be_put_be16(b + 2, (u16)(4 + n / 2));
  be_put_be32(b + 4, 1000);
  be_put_be32(b + 8, ssrc);
  be_put_be16(b + 12, seq);
  be_put_be16(b + 14, n);
  for (usz i = 0; i < n; i++) {
    be_put_be16(b + 16 + 2 * i, 0x8001);
  }
  wired_obuf_put(o, wired_span_of(b, 20 + 2 * (usz)n));
}

/* Feedback is agreed on, and the packet with the transport-wide number *wide
 * is on its way. */
static void ccpt_one_away(u16* wide) {
  ccpt_up();
  for (usz i = 0; i < 5; i++) {
    ccpt_p()->g.line[i].fb |= RTCSDP_FB_TCC | RTCSDP_FB_CCFB;
    ccpt_p()->g.line[i].tcc_ext = 5;
  }
  *wide = ccpt_p()->cc.tcc_seq;
  CHECK(ccpt_start(4, 1, 1000));
  rtcpet_drop();
}

static int ccpt_got_wide(u16 wide) {
  return rcsent_get(&ccpt_p()->cc.tcc[0], wide)->state == RCSENT_GOT;
}

/* However many reports come at once, in one datagram or in several, no more
 * than RTCP_TCC_MAX numbers are looked up in 100 ms, and the rest of the
 * report that passes that. The next ones count again. */
static void test_rtcpeer_cc_tcc_flood(void) {
  u8  buf[1300];
  u16 wide;
  ccpt_one_away(&wide);
  for (int k = 0; k < 3; k++) {
    wired_obuf o = obuf_of(buf, sizeof buf);
    for (int i = 0; i < 40; i++) {
      ccpt_put_tcc(&o, (u16)(wide + 1000), RTCP_TCC_MAX - 1);
    }
    ccpt_put_tcc(&o, wide, 1);
    ccpt_rtcp(&o);
    CHECK(ccpt_p()->cc.fb_read.n == 2 * (RTCP_TCC_MAX - 1));
    CHECK(!ccpt_got_wide(wide));
    rtcpet_now += k == 1 ? RTCPEER_CC_READ_MS - 1 : 0;
  }
  for (int k = 0; k < 2; k++) {
    wired_obuf o = obuf_of(buf, sizeof buf);
    ccpt_put_tcc(&o, wide, 1);
    ccpt_rtcp(&o);
    CHECK(ccpt_got_wide(wide) == k);
    rtcpet_now++;
  }
}

/* What a browser that gets RCRATE_MAX sends in that time is all read: 200
 * packets, in ten reports that name each of them twice. */
static void test_rtcpeer_cc_tcc_busy(void) {
  u8         buf[1300];
  wired_obuf o = obuf_of(buf, sizeof buf);
  u16        wide;
  ccpt_one_away(&wide);
  for (int i = 0; i < 9; i++) {
    ccpt_put_tcc(&o, (u16)(wide + 1000 + 20 * i), 40);
  }
  ccpt_put_tcc(&o, wide, 1);
  ccpt_rtcp(&o);
  CHECK(ccpt_got_wide(wide) && ccpt_p()->cc.fb_read.n == 361);
}

/* RFC 8888 reports share that. */
static void test_rtcpeer_cc_ccfb_flood(void) {
  u32 ssrc;
  u16 wide;
  ccpt_one_away(&wide);
  ssrc = ccpt_p()->g.tx[4].rtp.ssrc;
  for (int i = 0; i < 10; i++) {
    u8         buf[1300];
    wired_obuf o = obuf_of(buf, sizeof buf);
    ccpt_put_ccfb(&o, ssrc, (u16)(ccpt_last(4) + 1000), 560);
    ccpt_rtcp(&o);
  }
  CHECK(ccpt_p()->cc.fb_read.n == 4 * 560);
  for (int k = 0; k < 2; k++) {
    u8         buf[100];
    wired_obuf o = obuf_of(buf, sizeof buf);
    ccpt_put_ccfb(&o, ssrc, ccpt_last(4), 2);
    ccpt_rtcp(&o);
    CHECK(ccpt_got_wide(wide) == 0);
    CHECK(
        (rcsent_get(&ccpt_p()->cc.tx[4].log, ccpt_last(4))->state ==
         RCSENT_GOT) == k);
    rtcpet_now += RTCPEER_CC_READ_MS;
  }
}

/* A NACK asks for no more in 100 ms than can be kept (RFC 4585 6.2.1). */
static void test_rtcpeer_cc_nack_flood(void) {
  const wired_rtc_tally* t;
  ccpt_up();
  t = rtcpeer_cc_tally(ccpt_p(), 4);
  for (int k = 0; k < 4; k++) {
    u8         buf[1300];
    u16        seq[1100];
    wired_obuf o = obuf_of(buf, sizeof buf);
    for (usz i = 0; i < 1100; i++) {
      seq[i] = (u16)i;
    }
    CHECK(rtcp_put_nack(&o, 1000, ccpt_p()->g.tx[4].rtp.ssrc, seq, 1100));
    ccpt_rtcp(&o);
    CHECK(t->nack_in == (k < 3 ? RTCPEER_HIST : 2 * RTCPEER_HIST));
    rtcpet_now += k == 2 ? RTCPEER_CC_READ_MS : 0;
  }
}

/* A browser that held an SR for longer than it can have had it tells no round
 * trip: the rate keeps what it knows of the path now. */
static void test_rtcpeer_cc_rtt_of_this_path(void) {
  rtcp_sr sr = {0};
  ccpt_up();
  CHECK(ccpt_start(4, 1, 100));
  sr.ssrc = ccpt_p()->g.tx[4].rtp.ssrc;
  sr.ntp  = rtcp_ntp(rtcpet_r.cfg.epoch_ms + rtcpet_now);
  rtcpet_now += 400;
  ccpt_rr_sr(&sr, 0);
  CHECK(ccpt_p()->cc.rate.rtt_ms >= 399);
  rcrate_init(&ccpt_p()->cc.rate);
  rcrate_rtt(&ccpt_p()->cc.rate, 20);
  ccpt_rr_sr(&sr, 65536);
  CHECK(ccpt_p()->cc.rate.rtt_ms == 20);
}

void test_rtcpeer_cc(void) {
  test_rtcpeer_cc_paces();
  test_rtcpeer_cc_burst();
  test_rtcpeer_cc_coarse();
  test_rtcpeer_cc_sr_counts();
  test_rtcpeer_cc_nack_waiting();
  test_rtcpeer_cc_cuts();
  test_rtcpeer_cc_cuts_largest();
  test_rtcpeer_cc_max_bps();
  test_rtcpeer_cc_other_limits();
  test_rtcpeer_cc_opus_least();
  test_rtcpeer_cc_max_frames();
  test_rtcpeer_cc_limit_appears();
  test_rtcpeer_cc_stop_holds_queue();
  test_rtcpeer_cc_rate_falls();
  test_rtcpeer_cc_falls_over_skips();
  test_rtcpeer_cc_report_rest_gone();
  test_rtcpeer_cc_rtt();
  test_rtcpeer_cc_congested();
  test_rtcpeer_cc_below_breaker();
  test_rtcpeer_cc_nack_comes_and_goes();
  test_rtcpeer_cc_waits_over_skips();
  test_rtcpeer_cc_not_protected();
  test_rtcpeer_cc_full_of_skips();
  test_rtcpeer_cc_memory_moves();
  test_rtcpeer_cc_memory_stays();
  test_rtcpeer_cc_memory_of_another();
  test_rtcpeer_cc_max_fr_whole();
  test_rtcpeer_cc_limit_changes();
  test_rtcpeer_cc_limit_back();
  test_rtcpeer_cc_shed_due();
  test_rtcpeer_cc_dropped_is_gone();
  test_rtcpeer_cc_queue_starts_over();
  test_rtcpeer_cc_limit_end();
  test_rtcpeer_cc_tcc_flood();
  test_rtcpeer_cc_tcc_busy();
  test_rtcpeer_cc_ccfb_flood();
  test_rtcpeer_cc_nack_flood();
  test_rtcpeer_cc_rtt_of_this_path();
  test_rtcpeer_cc_rtcp_timeout();
  test_rtcpeer_cc_media_timeout();
  test_rtcpeer_cc_media_timeout_span();
  test_rtcpeer_cc_heard_reduced();
  test_rtcpeer_cc_ccfb();
  test_rtcpeer_cc_tcc();
  test_rtcpeer_cc_not_agreed();
  test_rtcpeer_cc_limit();
  test_rtcpeer_cc_reports_arrivals();
  test_rtcpeer_cc_rtcp_bw();
  test_rtcpeer_cc_bye();
  test_rtcpeer_cc_bye_goes_on();
  test_rtcpeer_cc_sdes_mid();
  test_rtcpeer_cc_tally();
  test_rtcpeer_cc_same_again();
  test_rtcpeer_cc_ccfb_unasked();
  test_rtcpeer_cc_ccfb_no_ecn();
  test_rtcpeer_cc_ccfb_no_resend();
}
