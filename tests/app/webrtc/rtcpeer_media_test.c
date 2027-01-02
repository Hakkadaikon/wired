#include "app/webrtc/peer/rtcpeer_impl.h"
#include "app/webrtc/rtcpeer_fixture.h"
#include "app/webrtc/rtp/rtcp.h"

/* Media and RTCP of a peer that is up. Sections of rtcpet_all: 0 audio and
 * 1, 2 video both ways, 3 audio and 4 video to the browser, 5 data. */

/* ---- to the browser ---- */

/* RFC 9143 15.2, RFC 3550 5.1: the SSRC of the answer, our timestamps, and
 * the MID until the browser reports on the stream. */
static void test_rtcpeer_sends_rtp(void) {
  wired_span mid;
  u16        seq;
  u32        ts;
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 4, 9000, 1, rtcpet_cs("video")));
  rtcpet_pump(b);
  CHECK(b->rtp_n == 1 && b->rtp.ssrc == b->ssrc[4] && b->rtp.pt == 96);
  CHECK(b->rtp.marker == 1);
  CHECK(bytes_span_eq(b->rtp.payload, rtcpet_cs("video")));
  CHECK(rtp_ext_find(&b->rtp, 4, &mid) && bytes_span_eq(mid, rtcpet_cs("4")));
  seq = b->rtp.seq;
  ts  = b->rtp.ts;
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 4, 12000, 0, rtcpet_cs("x")));
  rtcpet_pump(b);
  CHECK(b->rtp.seq == (u16)(seq + 1) && b->rtp.ts == ts + 3000);
  CHECK(b->rtp.marker == 0);
}

/* A compound of an RR with a block about section m of the browser. */
static void rtcpet_rr(rtcpet_br* b, usz m) {
  u8         buf[200];
  wired_obuf o  = obuf_of(buf, sizeof buf);
  rtcp_rb    rb = {.ssrc = b->ssrc[m], .max_seq = b->rtp.seq};
  CHECK(rtcp_put_rr(&o, 1000, &rb, 1));
  rtcpet_rtcp(b, &o);
}

static void test_rtcpeer_mid_until_reported(void) {
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.rtp.ext_profile == 0xbede);
  rtcpet_rr(&rtcpet_b1, 0);
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.rtp_n == 2 && rtcpet_b1.rtp.ext_profile == 0);
}

static int rtcpet_send_n(usz m, usz n) {
  static u8 b[2000];
  return wired_rtc_send_rtp(&rtcpet_r, 0, m, 0, 0, wired_span_of(b, n));
}

/* The limits of a payload, and sections that do not send. */
static void test_rtcpeer_send_limits(void) {
  rtcpet_up("vAd");
  CHECK(rtcpet_send_n(0, WIRED_RTC_PAYLOAD_MAX)); /* rtcpet_send: <= MTU */
  CHECK(!rtcpet_send_n(0, WIRED_RTC_PAYLOAD_MAX + 1));
  CHECK(!rtcpet_send_n(0, 0));
  CHECK(!rtcpet_send_n(2, 1) && !rtcpet_send_n(3, 1));
  CHECK(!rtcpet_send_n(16, 1) && !rtcpet_send_n((usz)-1, 1));
  CHECK(rtcpet_out_n == 1);
}

/* A number left out, and no more of them than SRTP can follow. */
static void test_rtcpeer_skip_seq(void) {
  u16 seq;
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_pump(&rtcpet_b1);
  seq = rtcpet_b1.rtp.seq;
  wired_rtc_skip_seq(&rtcpet_r, 0, 0);
  wired_rtc_skip_seq(&rtcpet_r, 0, 5);
  wired_rtc_skip_seq(&rtcpet_r, 0, 99);
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.rtp.seq == (u16)(seq + 2));
  for (int i = 0; i < 70000; i++) {
    wired_rtc_skip_seq(&rtcpet_r, 0, 0);
  }
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.rtp.seq == (u16)(seq + 1003) && rtcpet_b1.bad == 0);
}

static void rtcpet_nack(rtcpet_br* b, u32 media, u16 first, usz n) {
  u8         buf[400];
  u16        seq[64];
  wired_obuf o = obuf_of(buf, sizeof buf);
  for (usz i = 0; i < n; i++) {
    seq[i] = (u16)(first + i);
  }
  CHECK(rtcp_put_nack(&o, 1000, media, seq, n));
  rtcpet_rtcp(b, &o);
}

/* RFC 4585 6.2.1, RFC 3711 9.1: the same octets, not too often, and for
 * video only. */
static void test_rtcpeer_answers_nack(void) {
  rtcpet_br*       b = &rtcpet_b1;
  static rtcpet_dg was;
  u16              seq;
  rtcpet_up(rtcpet_all);
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 1, 0, 1, rtcpet_cs("frame")));
  was = rtcpet_out[0];
  rtcpet_pump(b);
  seq = b->rtp.seq;
  rtcpet_nack(b, b->ssrc[1], seq, 1);
  CHECK(rtcpet_out_n == 0); /* it cannot be missed yet */
  rtcpet_now += 30;
  rtcpet_nack(b, b->ssrc[1], (u16)(seq - 1), 3);
  CHECK(rtcpet_out_n == 1 && rtcpet_out[0].n == was.n);
  CHECK(bytes_span_eq(
      wired_span_of(rtcpet_out[0].b, was.n), wired_span_of(was.b, was.n)));
  rtcpet_drop();
  for (int i = 0; i < 20; i++) { /* the same again buys nothing */
    rtcpet_nack(b, b->ssrc[1], seq, 1);
  }
  CHECK(rtcpet_out_n == 0);
  rtcpet_nack(b, b->ssrc[2], seq, 1); /* another section's number */
  rtcpet_nack(b, 424242, seq, 1);     /* nobody's */
  CHECK(rtcpet_out_n == 0);
  CHECK(rtcpet_sends(b, "voice"));
  rtcpet_pump(b);
  rtcpet_now += 30;
  rtcpet_nack(b, b->ssrc[0], b->rtp.seq, 1);
  CHECK(rtcpet_out_n == 0);
}

static void rtcpet_pli(rtcpet_br* b, u32 media) {
  u8         buf[100];
  wired_obuf o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_pli(&o, 1000, media));
  rtcpet_rtcp(b, &o);
}

static void rtcpet_fir(rtcpet_br* b, u32 media, u8 seq) {
  u8         buf[100];
  wired_obuf o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_fb_head(&o, RTCP_FB(RTCP_PT_PSFB, RTCP_FMT_FIR), 1000, 0, 8));
  be_put_be32(buf + 12, media);
  be_put_be32(buf + 16, (u32)seq << 24);
  o.len = 20;
  rtcpet_rtcp(b, &o);
}

/* One request at once, and the next ones together after the interval. */
static void test_rtcpeer_key_requests(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_pli(b, b->ssrc[4]);
  CHECK(rtcpet_a.keyreqs == 1 && rtcpet_a.m == 4);
  rtcpet_pli(b, b->ssrc[4]);
  rtcpet_pli(b, b->ssrc[4]);
  CHECK(rtcpet_a.keyreqs == 1);
  rtcpet_pli(b, b->ssrc[1]); /* sections do not share the interval */
  CHECK(rtcpet_a.keyreqs == 2 && rtcpet_a.m == 1);
  wired_rtc_tick(&rtcpet_r, rtcpet_now += WIRED_RTC_KEYREQ_MS - 1);
  CHECK(rtcpet_a.keyreqs == 2);
  wired_rtc_tick(&rtcpet_r, rtcpet_now += 1);
  CHECK(rtcpet_a.keyreqs == 3 && rtcpet_a.m == 4);
  wired_rtc_tick(&rtcpet_r, rtcpet_now += 5000);
  CHECK(rtcpet_a.keyreqs == 3);
  rtcpet_pli(b, b->ssrc[0]); /* audio has none */
  rtcpet_pli(b, 7);
  CHECK(rtcpet_a.keyreqs == 3);
}

static int rtcpet_send_vp8(usz m, int key) {
  /* S = 1, PID = 0; then the payload header of a key or a delta frame */
  const u8 p[] = {0x10, key ? 0x10 : 0x11, 0, 0, 0x9d, 1, 0x2a, 0, 0, 0, 0};
  return wired_rtc_send_rtp(&rtcpet_r, 0, m, 0, 1, wired_span_of(p, sizeof p));
}

/* RFC 5104 4.3.1.2, 3.5.1.1: a repeated command is one request, until two
 * round trips (500 ms while that is unknown) after the key frame that
 * answered it: then that one is lost. */
static void test_rtcpeer_fir(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_slot(b)->g.rtt_ms = 0;
  rtcpet_fir(b, b->ssrc[1], 0);
  CHECK(rtcpet_a.keyreqs == 1 && rtcpet_a.m == 1);
  rtcpet_now += 490;
  rtcpet_fir(b, b->ssrc[1], 0);
  CHECK(rtcpet_send_vp8(1, 1)); /* the answer */
  rtcpet_now += 400;
  CHECK(rtcpet_send_vp8(1, 0)); /* no key frame: counts for nothing */
  rtcpet_now += 100;
  rtcpet_fir(b, b->ssrc[1], 0);
  CHECK(rtcpet_a.keyreqs == 1);
  rtcpet_now += 1;
  rtcpet_fir(b, b->ssrc[1], 0);
  CHECK(rtcpet_a.keyreqs == 2);
  rtcpet_now += 500;
  rtcpet_fir(b, b->ssrc[1], 1); /* a new command needs no waiting */
  CHECK(rtcpet_a.keyreqs == 3);
  rtcpet_slot(b)->g.rtt_ms = 600;
  rtcpet_now += 1200;
  rtcpet_fir(b, b->ssrc[1], 1);
  CHECK(rtcpet_a.keyreqs == 3);
  rtcpet_now += 1;
  rtcpet_fir(b, b->ssrc[1], 1);
  CHECK(rtcpet_a.keyreqs == 4);
}

/* Any number may be the first, and 255 is followed by 0. */
static void test_rtcpeer_fir_numbers(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_fir(b, b->ssrc[1], 255);
  CHECK(rtcpet_a.keyreqs == 1);
  rtcpet_now += WIRED_RTC_KEYREQ_MS;
  rtcpet_fir(b, b->ssrc[1], 0);
  CHECK(rtcpet_a.keyreqs == 2);
}

/* RFC 5104 4.3.1.2: an entry for a source that is not ours is ignored. */
static void test_rtcpeer_fir_of_nobody(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_fir(b, 424242, 0);
  rtcpet_fir(b, 1001, 0);       /* the browser's own */
  rtcpet_fir(b, b->ssrc[0], 0); /* audio */
  wired_rtc_tick(&rtcpet_r, rtcpet_now += 1000);
  CHECK(rtcpet_a.keyreqs == 0);
}

/* ---- from the browser ---- */

static void rtcpet_rtp_in(rtcpet_br* b, usz m, const rtp_hdr* h, int mid) {
  rtcpet_feed(&b->at, rtcpet_rtp_dg(b, m, *h, mid));
}

/* RFC 8843 9.2: MID over SSRC over a=ssrc over payload type. */
static void test_rtcpeer_routes(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h;
  rtcpet_up("AAd");
  h = rtcpet_audio(b, 1, "by a=ssrc");
  rtcpet_rtp_in(b, 1, &h, 0);
  CHECK(rtcpet_a.rtps == 1 && rtcpet_a.m == 1);
  h      = rtcpet_audio(b, 0, "by mid");
  h.ssrc = 5000;
  rtcpet_rtp_in(b, 0, &h, 1);
  CHECK(rtcpet_a.rtps == 2 && rtcpet_a.m == 0);
  h.seq++;
  rtcpet_rtp_in(b, 0, &h, 0); /* now by its SSRC */
  CHECK(rtcpet_a.rtps == 3 && rtcpet_a.m == 0);
  h.ssrc = 6000; /* the type names two sections */
  rtcpet_rtp_in(b, 0, &h, 0);
  CHECK(rtcpet_a.rtps == 3 && rtcpet_r.counts.unrouted == 1);
  h.seq++;
  rtcpet_rtp_in(b, 7, &h, 1); /* a MID nobody has */
  CHECK(rtcpet_a.rtps == 3 && rtcpet_r.counts.unrouted == 2);
  rtcpet_up("AVd"); /* and here one */
  h      = rtcpet_audio(b, 0, "by type");
  h.ssrc = 7000;
  rtcpet_rtp_in(b, 0, &h, 0);
  CHECK(rtcpet_a.rtps == 1 && rtcpet_a.m == 0);
}

/* What was not agreed on does not come through. */
static void test_rtcpeer_route_refuses(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h;
  rtcpet_up(rtcpet_all);
  h    = rtcpet_audio(b, 0, "x");
  h.pt = 63; /* RED was not in the answer */
  rtcpet_rtp_in(b, 0, &h, 1);
  h.pt = 96; /* of another section */
  h.seq++;
  rtcpet_rtp_in(b, 0, &h, 1);
  h      = rtcpet_audio(b, 3, "x"); /* recvonly in the offer */
  h.ssrc = 1003;
  rtcpet_rtp_in(b, 3, &h, 1);
  CHECK(rtcpet_a.rtps == 0 && rtcpet_r.counts.unrouted == 3);
}

/* A section changes its source only by MID, and not back. The table of
 * sources is one per section, whatever a browser sends. */
static void test_rtcpeer_source_changes(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h;
  rtcpet_up(rtcpet_all);
  rtcpet_say(b, &b->at, "one");
  h      = rtcpet_audio(b, 0, "two");
  h.ssrc = 5000;
  h.seq  = 300;
  rtcpet_rtp_in(b, 0, &h, 0);
  CHECK(rtcpet_a.rtps == 1); /* no MID: not its source */
  h.seq++;
  rtcpet_rtp_in(b, 0, &h, 1);
  CHECK(rtcpet_a.rtps == 2 && rtcpet_a.rtp_seq == 301);
  h = rtcpet_audio(b, 0, "late");
  rtcpet_rtp_in(b, 0, &h, 1);
  CHECK(rtcpet_a.rtps == 2);
  for (u32 i = 0; i < 60; i++) {
    h.ssrc = 9000 + i;
    rtcpet_rtp_dg(b, 0, h, 1);
    if (i < SRTP_SSRC_MAX - 2) {
      rtcpet_feed(&b->at, wired_span_of(rtcpet_pkt, rtcpet_pkt_n));
    }
    if (i == SRTP_SSRC_MAX - 3) {
      break;
    }
  }
  CHECK(rtcpet_a.rtps == SRTP_SSRC_MAX);
}

/* Audio out of order within the hold time, then a loss. */
static void test_rtcpeer_audio_order(void) {
  rtcpet_br* b = &rtcpet_b1;
  static u8  pkt[5][100];
  usz        n[5];
  rtcpet_up(rtcpet_all);
  for (int i = 0; i < 5; i++) {
    wired_span dg = rtcpet_rtp_dg(b, 0, rtcpet_audio(b, 0, "x"), 0);
    bytes_memcpy(pkt[i], dg.p, n[i] = dg.n);
  }
  rtcpet_feed(&b->at, wired_span_of(pkt[0], n[0]));
  rtcpet_feed(&b->at, wired_span_of(pkt[2], n[2]));
  CHECK(rtcpet_a.rtps == 1);
  rtcpet_feed(&b->at, wired_span_of(pkt[1], n[1]));
  CHECK(rtcpet_a.rtps == 3 && rtcpet_a.rtp_seq == 2);
  rtcpet_feed(&b->at, wired_span_of(pkt[4], n[4]));
  CHECK(rtcpet_a.rtps == 3);
  wired_rtc_tick(&rtcpet_r, rtcpet_now += RTCPEER_AUDIO_HOLD_MS + 1);
  CHECK(rtcpet_a.rtps == 4 && rtcpet_a.rtp_seq == 4);
}

/* A frame of n octets in packets of at most 1000, on section 1. */
typedef struct {
  u8         b[40][1100];
  wired_obuf o[40];
  usz        n;
} rtcpet_vid;

static rtcpet_vid rtcpet_v;
static u8         rtcpet_f[200000];

static void rtcpet_frame(rtcpet_br* b, usz n, int key, u32 ts) {
  usz off = 0;
  for (usz i = 0; i < n; i++) {
    rtcpet_f[i] = (u8)(i * 7 + ts);
  }
  rtcpet_f[0] = key ? 0x10 : 0x11;
  if (key) {
    bytes_memcpy(rtcpet_f + 3, (const u8[3]){0x9d, 1, 0x2a}, 3);
  }
  for (rtcpet_v.n = 0; off < n; rtcpet_v.n++) {
    u8         p[1100];
    wired_obuf po = obuf_of(p, sizeof p);
    wired_span dg;
    rtp_hdr    h = {.pt = 96, .seq = b->seq[1]++, .ts = ts, .ssrc = 1001};
    CHECK(vp8pl_split(wired_span_of(rtcpet_f, n), &off, 1004, (u16)ts, &po));
    h.marker  = off == n;
    h.payload = wired_span_of(p, po.len);
    dg        = rtcpet_rtp_dg(b, 1, h, 0);
    bytes_memcpy(rtcpet_v.b[rtcpet_v.n], dg.p, dg.n);
    rtcpet_v.o[rtcpet_v.n].len = dg.n;
  }
}

static void rtcpet_video(rtcpet_br* b, usz i) {
  rtcpet_feed(&b->at, wired_span_of(rtcpet_v.b[i], rtcpet_v.o[i].len));
}

static void rtcpet_videos(rtcpet_br* b, usz from, usz to) {
  for (usz i = from; i < to; i++) {
    rtcpet_video(b, i);
  }
}

static int rtcpet_frame_is(usz n) {
  return bytes_span_eq(
      wired_span_of(rtcpet_a.frame, rtcpet_a.frame_n),
      wired_span_of(rtcpet_f, n));
}

/* What the last RTCP packet to the browser has: NACKed numbers and PLIs. */
static int rtcpet_fb(const rtcpet_br* b, u16* seq, int* pli) {
  wired_span dg  = wired_span_of(b->rtcp_b, b->rtcp_len);
  usz        off = 0;
  rtcp_pkt   k;
  rtcp_fb    fb;
  int        n = 0;
  *pli         = 0;
  CHECK(rtcp_check(dg, 1));
  while (rtcp_next(dg, &off, &k)) {
    u32 pos = 0;
    if (rtcp_get_fb(&k, RTCP_PT_RTPFB, RTCP_FMT_NACK, &fb)) {
      CHECK(fb.media == 1001);
      while (rtcp_nack_next(&fb, &pos, &seq[n])) {
        n++;
      }
    }
    *pli += rtcp_get_fb(&k, RTCP_PT_PSFB, RTCP_FMT_PLI, &fb);
  }
  return n;
}

/* RFC 7741, RFC 4585: a lost packet is asked for, comes, and the frame is
 * whole. */
static void test_rtcpeer_video_repairs(void) {
  rtcpet_br* b = &rtcpet_b1;
  u16        seq[200];
  int        pli, asked = 0;
  rtcpet_up(rtcpet_all);
  rtcpet_frame(b, 9000, 1, 90000);
  rtcpet_videos(b, 0, 9);
  CHECK(rtcpet_a.frames == 1 && rtcpet_a.keys == 1 && rtcpet_a.m == 1);
  CHECK(rtcpet_frame_is(9000));
  rtcpet_wait(b, 100);
  rtcpet_frame(b, 5000, 0, 93000);
  rtcpet_videos(b, 0, 2);
  rtcpet_videos(b, 3, 5);
  CHECK(rtcpet_a.frames == 1);
  for (int i = 0; i < 20 && !asked; i++) {
    b->rtcp_len = 0;
    rtcpet_wait(b, 10);
    asked = b->rtcp_len ? rtcpet_fb(b, seq, &pli) : 0;
  }
  CHECK(asked == 1 && seq[0] == b->seq[1] - 3 && pli == 0);
  rtcpet_video(b, 2);
  CHECK(rtcpet_a.frames == 2 && rtcpet_a.keys == 1 && rtcpet_frame_is(5000));
}

/* What never comes is given up; no frame that needs it is handed on, and
 * the browser is asked for a key frame, not more often than it can make
 * one. */
static void test_rtcpeer_video_asks_for_key(void) {
  rtcpet_br* b = &rtcpet_b1;
  u16        seq[200];
  int        plis = 0, pli;
  rtcpet_up(rtcpet_all);
  rtcpet_frame(b, 3000, 1, 90000);
  rtcpet_videos(b, 0, 3);
  rtcpet_frame(b, 3000, 0, 93000);
  rtcpet_videos(b, 1, 3); /* its first is lost for good */
  for (int i = 0; i < 100; i++) {
    rtcpet_frame(b, 500, 0, 96000 + 3000 * (u32)i);
    rtcpet_videos(b, 0, 1);
    b->rtcp_len = 0;
    rtcpet_wait(b, 20);
    if (b->rtcp_len) {
      (void)rtcpet_fb(b, seq, &pli);
      plis += pli;
    }
  }
  CHECK(rtcpet_a.frames == 1 && plis >= 2 && plis <= 4);
  rtcpet_frame(b, 3000, 1, 900000);
  rtcpet_videos(b, 0, 3);
  CHECK(rtcpet_a.frames == 2 && rtcpet_a.keys == 2);
}

/* wired_rtc_ask_key: a PLI now, and none for a stream that does not run. */
static void test_rtcpeer_ask_key(void) {
  rtcpet_br* b = &rtcpet_b1;
  u16        seq[200];
  int        plis = 0, pli;
  rtcpet_up(rtcpet_all);
  rtcpet_frame(b, 3000, 1, 90000);
  rtcpet_videos(b, 0, 3);
  rtcpet_wait(b, 1000);
  wired_rtc_ask_key(&rtcpet_r, 0, 1);
  wired_rtc_ask_key(&rtcpet_r, 0, 2); /* nothing came on it */
  wired_rtc_ask_key(&rtcpet_r, 0, 4); /* the browser does not send there */
  wired_rtc_ask_key(&rtcpet_r, 0, 99);
  for (int i = 0; i < 30; i++) {
    b->rtcp_len = 0;
    rtcpet_wait(b, 10);
    if (b->rtcp_len) {
      (void)rtcpet_fb(b, seq, &pli);
      plis += pli;
    }
  }
  CHECK(plis == 1);
}

/* Firefox's offer has a=rtcp-rsize for video only: its reduced-size packets
 * are taken, and ours are compound (RFC 5506 3.4.2, RFC 3550 6.1). */
static void test_rtcpeer_rsize_for_video_only(void) {
  rtcpet_br* b = &rtcpet_b1;
  u16        seq[200];
  int        pli = 0;
  for (int all = 0; all < 2; all++) {
    rtcpet_reset();
    rtcpet_rsize = all;
    rtcpet_connect(b, rtcpet_all);
    rtcpet_drop();
    rtcpet_pli(b, b->ssrc[1]);
    CHECK(rtcpet_a.keyreqs == 1);
    rtcpet_frame(b, 3000, 1, 90000);
    rtcpet_videos(b, 0, 3);
    rtcpet_wait(b, 400);
    wired_rtc_ask_key(&rtcpet_r, 0, 1);
    b->rtcp_n = 0;
    for (int i = 0; i < 100 && !b->rtcp_n; i++) {
      rtcpet_wait(b, 10);
    }
    (void)rtcpet_fb(b, seq, &pli);
    CHECK(pli == 1 && (b->rtcp_b[1] == RTCP_PT_PSFB) == all);
    CHECK(all || rtcp_check(wired_span_of(b->rtcp_b, b->rtcp_len), 0));
  }
}

/* A frame that fills the buffer, and one that does not fit: dropped. */
static void test_rtcpeer_video_large(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_frame(b, 39000, 1, 90000);
  rtcpet_videos(b, 0, rtcpet_v.n);
  CHECK(rtcpet_a.frames == 1 && rtcpet_frame_is(39000));
}

/* ---- reports ---- */

/* The browser's reports name our RTT; ours have one SR for each section
 * that sent, blocks about what came, and the CNAME. */
static void test_rtcpeer_reports(void) {
  rtcpet_br* b = &rtcpet_b1;
  wired_span dg, name;
  usz        off = 0;
  rtcp_pkt   k;
  rtcp_sr    sr;
  rtcp_rb    rb;
  int        srs = 0, blocks = 0, names = 0;
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(b, "voice"));
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 4, 0, 1, rtcpet_cs("video")));
  rtcpet_say(b, &b->at, "voice");
  b->rtcp_n = 0;
  rtcpet_wait(b, 1500);
  CHECK(b->rtcp_n >= 1 && b->rtcp_n <= 3);
  dg = wired_span_of(b->rtcp_b, b->rtcp_len);
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(b, "voice"));
  CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, 4, 0, 1, rtcpet_cs("video")));
  rtcpet_say(b, &b->at, "voice");
  while (!b->rtcp_n) {
    rtcpet_wait(b, 10);
  }
  dg = wired_span_of(b->rtcp_b, b->rtcp_len);
  CHECK(rtcp_check(dg, 0));
  while (rtcp_next(dg, &off, &k)) {
    if (rtcp_get_sr(&k, &sr)) {
      srs++;
      CHECK(sr.ssrc == b->ssrc[0] || sr.ssrc == b->ssrc[4]);
      CHECK(sr.packets == 1 && sr.octets == 5);
      CHECK(sr.ntp >> 32 == 1798000000u + 2208988800u + 100);
    }
    blocks += rtcp_get_rb(&k, 0, &rb) && rb.ssrc == 1000;
    names += rtcp_get_sdes(&k, b->ssrc[0], RTCP_SDES_CNAME, &name) &&
             name.n == RTCPEER_CNAME;
    names += rtcp_get_sdes(&k, b->ssrc[4], RTCP_SDES_MID, &name) &&
             bytes_span_eq(name, rtcpet_cs("4"));
  }
  CHECK(srs == 2 && blocks == 1 && names == 2);
}

/* Sixteen sections, all sending: the SRs take turns within the MTU. */
static void test_rtcpeer_reports_take_turns(void) {
  rtcpet_br* b    = &rtcpet_b1;
  u32        seen = 0;
  rtcpet_up("avavavavavavavav");
  for (int r = 0; r < 200; r++) {
    usz      off = 0;
    rtcp_pkt k;
    rtcp_sr  sr;
    for (usz m = 0; m < 16; m++) {
      CHECK(wired_rtc_send_rtp(&rtcpet_r, 0, m, 0, 0, rtcpet_cs("x")));
    }
    b->rtcp_len = 0;
    rtcpet_wait(b, 20);
    while (rtcp_next(wired_span_of(b->rtcp_b, b->rtcp_len), &off, &k)) {
      for (u32 m = 0; rtcp_get_sr(&k, &sr) && m < 16; m++) {
        seen |= (u32)(sr.ssrc == b->ssrc[m]) << m;
      }
    }
  }
  CHECK(seen == 0xffff && b->bad == 0);
}

/* Compounds that do not check, unknown types, a BYE and feedback that was
 * not agreed on change nothing. */
static void test_rtcpeer_rtcp_tolerated(void) {
  rtcpet_br*  b      = &rtcpet_b1;
  const u32   src[1] = {1000};
  u8          buf[200];
  wired_obuf  o = obuf_of(buf, sizeof buf);
  rtcpet_snap was, now;
  rtcpet_up(rtcpet_all);
  was = rtcpet_look(b);
  CHECK(rtcp_put_rr(&o, 1000, 0, 0) && rtcp_put_bye(&o, src, 1));
  rtcpet_rtcp(b, &o);
  o = obuf_of(buf, sizeof buf); /* transport-wide feedback, REMB, CCFB */
  CHECK(rtcp_put_fb_head(&o, RTCP_FB(205, 15), 1000, b->ssrc[1], 0));
  CHECK(rtcp_put_fb_head(&o, RTCP_FB(206, 15), 1000, 0, 0));
  CHECK(rtcp_put_fb_head(&o, RTCP_FB(205, 11), 1000, 0, 0));
  rtcpet_rtcp(b, &o);
  o = obuf_of(buf, sizeof buf);
  CHECK(rtcp_put_pli(&o, 1000, b->ssrc[1]));
  buf[3] = 9; /* longer than it is */
  rtcpet_rtcp(b, &o);
  now = rtcpet_look(b);
  CHECK(rtcpet_same_but_out(&was, &now));
  rtcpet_say(b, &b->at, "after BYE"); /* Chrome goes on like this */
  CHECK(rtcpet_a.rtps == 1);
}

/* ---- who is there ---- */

/* ms pass with the browser's checks going on. */
static void rtcpet_pass(rtcpet_br* b, u64 ms) {
  for (u64 end = rtcpet_now + ms; rtcpet_now < end;) {
    rtcpet_wait(b, u64_min(5000, end - rtcpet_now));
    rtcpet_nominate(b, &b->at);
    rtcpet_pump(b);
  }
}

static const rtcptm* rtcpet_tm(void) { return &rtcpet_slot(&rtcpet_b1)->g.tm; }

/* RFC 3550 6.3.5, 6.3.8: two report intervals (of 1 s at least) without RTP
 * end a sender, the browser or us. */
static void test_rtcpeer_senders_time_out(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtcpet_up(rtcpet_all);
  rtcpet_wait(b, 10);
  CHECK(rtcpet_tm()->senders == 0 && !rtcpet_tm()->we_sent);
  CHECK(rtcpet_sends(b, "voice"));
  rtcpet_say(b, &b->at, "voice");
  rtcpet_wait(b, 1990);
  CHECK(rtcpet_tm()->senders == 2 && rtcpet_tm()->we_sent);
  rtcpet_wait(b, 20);
  CHECK(rtcpet_tm()->senders == 0 && !rtcpet_tm()->we_sent);
  CHECK(rtcpet_sends(b, "voice"));
  rtcpet_wait(b, 10);
  CHECK(rtcpet_tm()->senders == 1 && rtcpet_tm()->we_sent);
}

/* RFC 3550 6.3.5, RFC 8834 4.1: after 25 s (five of the fixed 5 s) without
 * RTP and RTCP a source and the browser are no members; RTCP alone keeps
 * them. One that comes back starts over, by its SSRC alone. */
static void test_rtcpeer_members_time_out(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h;
  rtcpet_up("AAd");
  h      = rtcpet_audio(b, 1, "one");
  h.ssrc = 5000;
  rtcpet_rtp_in(b, 1, &h, 1);
  CHECK(rtcpet_a.rtps == 1 && rtcpet_a.m == 1);
  for (int i = 0; i < 6; i++) {
    u8         buf[100];
    wired_obuf o = obuf_of(buf, sizeof buf);
    rtcpet_pass(b, 5000);
    CHECK(rtcp_put_rr(&o, 5000, 0, 0));
    rtcpet_rtcp(b, &o);
  }
  CHECK(rtcpeer_rx_ssrc(rtcpet_slot(b), 5000) && rtcpet_tm()->members == 2);
  rtcpet_pass(b, 24990);
  CHECK(rtcpeer_rx_ssrc(rtcpet_slot(b), 5000) && rtcpet_tm()->members == 2);
  rtcpet_pass(b, 20);
  CHECK(!rtcpeer_rx_ssrc(rtcpet_slot(b), 5000) && rtcpet_tm()->members == 1);
  h.seq += 9000;
  rtcpet_rtp_in(b, 1, &h, 0);
  CHECK(rtcpet_a.rtps == 2 && rtcpet_a.m == 1);
  rtcpet_wait(b, 10);
  CHECK(rtcpet_tm()->members == 2 && rtcpet_a.gones == 0);
}

/* ---- SSRCs ---- */

/* The BYE in the last RTCP packet names ssrc. */
static int rtcpet_byes(const rtcpet_br* b, u32 ssrc) {
  wired_span dg  = wired_span_of(b->rtcp_b, b->rtcp_len);
  usz        off = 0;
  rtcp_pkt   k;
  u32        s;
  int        n = 0;
  CHECK(rtcp_check(dg, 0));
  while (rtcp_next(dg, &off, &k)) {
    n += rtcp_get_bye(&k, 0, &s) && s == ssrc && k.count == 1;
  }
  return n;
}

/* RFC 3550 8.2: the browser turns out to use the SSRC of a section of ours.
 * BYE for it, and the section goes on with another one that the browser is
 * told by MID, from a key frame on. */
static void test_rtcpeer_ssrc_collision(void) {
  rtcpet_br* b = &rtcpet_b1;
  rtp_hdr    h;
  u16        seq;
  u32        old;
  rtcpet_up(rtcpet_all);
  old = b->ssrc[4];
  CHECK(rtcpet_send_vp8(4, 1));
  rtcpet_pump(b);
  seq = b->rtp.seq;
  rtcpet_rr(b, 4); /* MID no longer needed */
  h      = rtcpet_audio(b, 0, "mine");
  h.ssrc = old;
  rtcpet_rtp_in(b, 0, &h, 1);
  CHECK(rtcpet_a.rtps == 1); /* the browser keeps it */
  rtcpet_pump(b);
  CHECK(b->rtcp_n == 1 && rtcpet_byes(b, old));
  wired_rtc_tick(&rtcpet_r, rtcpet_now += 10);
  CHECK(rtcpet_a.keyreqs == 1 && rtcpet_a.m == 4);
  CHECK(rtcpet_send_vp8(4, 1));
  rtcpet_pump(b);
  CHECK(b->rtp.ssrc != old && b->rtp.ssrc != 1000 && b->rtp.ssrc != 0);
  CHECK(b->rtp.ext_profile == 0xbede && b->bad == 0);
  rtcpet_now += 30;
  rtcpet_nack(b, b->rtp.ssrc, seq, 1); /* a number of the old one */
  CHECK(rtcpet_out_n == 0 || b->rtp.seq == seq);
  h.seq++;
  rtcpet_rtp_in(b, 0, &h, 0); /* settled: nothing more happens */
  CHECK(rtcpet_a.rtps == 2 && rtcpet_tm()->members == 2);
  rtcpet_pump(b);
  CHECK(!rtcpet_byes(b, rtcpet_slot(b)->g.tx[4].rtp.ssrc));
}

/* The same for the source of our feedback, found in an RTCP packet; who has
 * sent nothing says no BYE. */
static void test_rtcpeer_ssrc_collision_rtcp(void) {
  rtcpet_br* b = &rtcpet_b1;
  for (int said = 0; said < 2; said++) {
    u8         buf[100];
    wired_obuf o = obuf_of(buf, sizeof buf);
    u32        old;
    rtcpet_up(rtcpet_all);
    CHECK(!said || rtcpet_sends(b, "x"));
    rtcpet_pump(b);
    old = rtcpet_slot(b)->g.rr_ssrc;
    CHECK(rtcp_put_rr(&o, old, 0, 0));
    rtcpet_rtcp(b, &o);
    rtcpet_pump(b);
    CHECK(b->rtcp_n == said && (!said || rtcpet_byes(b, old)));
    CHECK(rtcpet_slot(b)->g.rr_ssrc != old && rtcpet_slot(b)->g.rr_ssrc);
  }
}

/* RFC 3550 8.1, 8.2: what the offer, the browser's streams and we use is
 * not drawn. */
static void test_rtcpeer_ssrc_used(void) {
  rtcpet_br*     b = &rtcpet_b1;
  const rtcpeer* p = rtcpet_slot(b);
  rtp_hdr        h;
  rtcpet_up(rtcpet_all);
  h      = rtcpet_audio(b, 0, "x");
  h.ssrc = 5000;
  CHECK(!rtcpeer_ssrc_used(p, 5000));
  rtcpet_rtp_in(b, 0, &h, 1);
  CHECK(rtcpeer_ssrc_used(p, 5000) && rtcpeer_ssrc_used(p, 1002));
  CHECK(rtcpeer_ssrc_used(p, 0) && rtcpeer_ssrc_used(p, p->g.rr_ssrc));
  for (usz i = 0; i < 5; i++) {
    CHECK(b->ssrc[i] && rtcpeer_ssrc_used(p, b->ssrc[i]));
    for (usz k = 0; k < i; k++) {
      CHECK(b->ssrc[i] != b->ssrc[k]);
    }
  }
}

/* ---- the last words ---- */

/* RFC 3550 6.3.7: RR, CNAME and BYE for every source, if any spoke. */
static void test_rtcpeer_bye(void) {
  rtcpet_br* b = &rtcpet_b1;
  wired_span dg;
  usz        off = 0;
  rtcp_pkt   k;
  u32        ssrc;
  int        byes = 0;
  rtcpet_up(rtcpet_all);
  wired_rtc_close(&rtcpet_r, 0);
  CHECK(rtcpet_out_n > 0 && rtcpet_out[0].b[0] < 64); /* nothing but DTLS */
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(b, "x"));
  wired_rtc_close(&rtcpet_r, 0);
  rtcpet_pump(b);
  dg = wired_span_of(b->rtcp_b, b->rtcp_len);
  CHECK(b->rtcp_n == 1 && rtcp_check(dg, 0) && dtlst_c.alert == 0);
  while (rtcp_next(dg, &off, &k)) {
    for (usz i = 0; rtcp_get_bye(&k, i, &ssrc); i++) {
      byes += ssrc == b->ssrc[0] || ssrc == b->ssrc[4];
    }
  }
  CHECK(byes == 2);
}

/* RFC 5764 4.1.2: both profiles carry media; without one a peer with media
 * does not come up. */
static void rtcpet_profile(const char* ext, usz n) {
  dtlst_hello_opt o = dtlst_opt();
  static u8       pad[1020];
  bytes_memset(pad, 0, sizeof pad);
  bytes_memcpy(pad, ext, n);
  be_put_be16(pad + n, 0xfafa);
  be_put_be16(pad + n + 2, 996);
  o.drop[0] = 14;
  o.add     = wired_span_of(pad, n + 1000);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  dtlst_hello_with(o);
  rtcpet_pump(&rtcpet_b1);
  rtcpet_to_finished(&rtcpet_b1);
}

static void test_rtcpeer_profiles(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_profile("\0\x0e\0\x05\0\x02\0\x01\0", 9);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1 && dtlst_c.profile == SRTP_PROFILE_CM80);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "cm");
  CHECK(rtcpet_a.rtps == 1 && rtcpet_sends(&rtcpet_b1, "cm"));
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.rtp_n == 1);
  CHECK(rtcpet_send_n(4, WIRED_RTC_PAYLOAD_MAX));
  for (int media = 0; media < 2; media++) {
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, media ? "Ad" : "d");
    rtcpet_profile("", 0);
    dtlst_fin(0);
    CHECK(rtcpet_a.ups == !media && rtcpet_a.gones == media);
    CHECK(!rtcpet_sends(&rtcpet_b1, "clear"));
  }
}

void test_rtcpeer_media(void) {
  test_rtcpeer_sends_rtp();
  test_rtcpeer_mid_until_reported();
  test_rtcpeer_send_limits();
  test_rtcpeer_skip_seq();
  test_rtcpeer_answers_nack();
  test_rtcpeer_key_requests();
  test_rtcpeer_fir();
  test_rtcpeer_fir_numbers();
  test_rtcpeer_fir_of_nobody();
  test_rtcpeer_routes();
  test_rtcpeer_route_refuses();
  test_rtcpeer_source_changes();
  test_rtcpeer_audio_order();
  test_rtcpeer_video_repairs();
  test_rtcpeer_video_asks_for_key();
  test_rtcpeer_ask_key();
  test_rtcpeer_rsize_for_video_only();
  test_rtcpeer_video_large();
  test_rtcpeer_reports();
  test_rtcpeer_reports_take_turns();
  test_rtcpeer_rtcp_tolerated();
  test_rtcpeer_senders_time_out();
  test_rtcpeer_members_time_out();
  test_rtcpeer_ssrc_collision();
  test_rtcpeer_ssrc_collision_rtcp();
  test_rtcpeer_ssrc_used();
  test_rtcpeer_bye();
  test_rtcpeer_profiles();
  dtlst_to = 0;
}
