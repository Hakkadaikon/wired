#include "app/webrtc/rtcpeer_fixture.h"

/* What wired_rtc_cfg can ask for: marking, limits, the name in STUN. */

/* ---- DSCP ---- */

/* Every datagram sent from the i-th on has the mark of its class: by its
 * first octet, and for media by the SSRC. */
static int rtcpeot_marked(usz from, u8 ctl, u8 audio, u8 video, u8 data) {
  int ok = from < rtcpet_out_n;
  for (usz i = from; i < rtcpet_out_n; i++) {
    const rtcpet_dg* d    = &rtcpet_out[i];
    u8               want = ctl;
    if (d->b[0] >= 20 && d->b[0] < 64) {
      want = data;
    } else if (d->b[0] >= 128 && (d->b[1] & 127) == 111) {
      want = audio;
    } else if (d->b[0] >= 128 && (d->b[1] & 127) == 96) {
      want = video;
    }
    ok &= d->dscp == want;
  }
  return ok;
}

/* RFC 8837 5, Table 1. STUN and RTCP go like the audio. */
static void test_rtcpeer_marks(void) {
  static const u8 t[WIRED_RTC_PRIOS][3] = {
      [WIRED_RTC_PRIO_LOW]      = {0, 0, 0},
      [WIRED_RTC_PRIO_VERY_LOW] = {1, 1, 1},
      [WIRED_RTC_PRIO_MEDIUM]   = {46, 36, 10},
      [WIRED_RTC_PRIO_HIGH]     = {46, 34, 18}};
  for (u8 q = 0; q < WIRED_RTC_PRIOS; q++) {
    rtcpet_reset();
    rtcpet_r.cfg.audio_prio = rtcpet_r.cfg.video_prio = rtcpet_r.cfg.data_prio =
        q;
    rtcpet_connect(&rtcpet_b1, "AVd");
    rtcpet_channel(&rtcpet_b1);
    rtcpet_drop();
    CHECK(rtcpet_sends(&rtcpet_b1, "audio"));
    CHECK(wired_rtc_send_rtp(
        &rtcpet_r, (usz)rtcpet_b1.peer, 1, 0, 1, rtcpet_cs("\x10v")));
    CHECK(wired_rtc_send_msg(
        &rtcpet_r, (usz)rtcpet_b1.peer, 1, rtcpet_cs("msg")));
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
    CHECK(rtcpet_out_n >= 4);
    for (int i = 0; i < 100; i++) {
      wired_rtc_tick(&rtcpet_r, rtcpet_now += 20); /* reports */
    }
    CHECK(rtcpeot_marked(0, t[q][0], t[q][0], t[q][1], t[q][2]));
  }
}

/* A priority for each class, and the marking of STUN and RTCP when there
 * is no audio. */
static void test_rtcpeer_marks_by_class(void) {
  static const struct {
    const char* kinds;
    u8          ctl;
  } t[] = {{"AVd", 46}, {"Vd", 1}, {"d", 18}};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    rtcpet_reset();
    rtcpet_r.cfg.audio_prio = WIRED_RTC_PRIO_MEDIUM;
    rtcpet_r.cfg.video_prio = WIRED_RTC_PRIO_VERY_LOW;
    rtcpet_r.cfg.data_prio  = WIRED_RTC_PRIO_HIGH;
    rtcpet_connect(&rtcpet_b1, t[i].kinds);
    rtcpet_drop();
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
    CHECK(rtcpeot_marked(0, t[i].ctl, 46, 1, 18));
  }
}

/* ---- limits ---- */

/* RFC 8866 5.8, RFC 3890 6.2: what the browser shall send at most, in the
 * sections it sends in. */
static void test_rtcpeer_answer_limits(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, "AVavd") >= 0);
  CHECK(!rtcpet_attr("\r\nb=", 0));
  rtcpet_reset();
  rtcpet_r.cfg.audio_bps = 64000;
  rtcpet_r.cfg.video_bps = 2500000;
  CHECK(rtcpet_accept(&rtcpet_b1, "AVavd") >= 0);
  CHECK(rtcpet_attr("b=TIAS:64000\r", 0) && !rtcpet_attr("b=TIAS:64000\r", 1));
  CHECK(rtcpet_attr("b=TIAS:2500000\r", 0) != 0);
  CHECK(!rtcpet_attr("b=TIAS:", 2) && !rtcpet_attr("b=AS:", 2));
}

/* ---- SOFTWARE ---- */

/* RFC 8489 14.14: in the answer to a check that proved the password and in
 * our own checks, when it is asked for. */
static void test_rtcpeer_says_software(void) {
  const char* says[2] = {"", "wired"};
  for (int i = 0; i < 2; i++) {
    stun_attr a;
    rtcpet_reset();
    rtcpet_r.cfg.software = rtcpet_cs(says[i]);
    CHECK(rtcpet_accept(&rtcpet_b1, "Ad") >= 0);
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
    CHECK(rtcpet_out_n == 2);
    for (usz k = 0; k < rtcpet_out_n; k++) {
      wired_span dg = wired_span_of(rtcpet_out[k].b, rtcpet_out[k].n);
      CHECK(stun_ok(dg) && stun_find(dg, STUN_SOFTWARE, &a) == i);
      CHECK(!i || bytes_span_eq(a.v, rtcpet_cs("wired")));
    }
  }
}

/* ---- configuration ---- */

static int rtcpeot_init(const wired_rtc_cfg* c) {
  static wired_rtc r;
  return wired_rtc_init(&r, c, rtcpet_slots, 1);
}

static void test_rtcpeer_option_limits(void) {
  static const char name[] =
      "0123456789012345678901234567890123456789012345678901234567890123+";
  for (int i = 0; i < 6; i++) {
    wired_rtc_cfg c   = rtcpet_cfg();
    u8*           m[] = {
        &c.audio_prio, &c.video_prio, &c.data_prio, &c.rtcp_pct,
        &c.rtcp_tx_pct};
    for (int bad = 0; bad < 2; bad++) {
      if (i < 5) {
        *m[i] = (u8)((i < 3 ? WIRED_RTC_PRIOS - 1 : 100) + bad);
      } else {
        c.software =
            wired_span_of((const u8*)name, (usz)(ICELITE_SOFTWARE_MAX + bad));
      }
      CHECK(rtcpeot_init(&c) == !bad);
    }
  }
}

void test_rtcpeer_opt(void) {
  test_rtcpeer_marks();
  test_rtcpeer_marks_by_class();
  test_rtcpeer_answer_limits();
  test_rtcpeer_says_software();
  test_rtcpeer_option_limits();
}
