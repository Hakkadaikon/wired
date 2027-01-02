#include "app/webrtc/rtcpeer_fixture.h"

/* The life of one slot: the predicates of tasks/loopeng/RtcPeer.tla
 * (tasks/test-design/RtcPeer.md; T and M numbers are its tests and
 * guards). Where RFC 8445 9 made the design differ from the model, the test
 * checks the property the guard is for. What moves the path is in
 * rtcpeer_path_test.c. */

/* ---- coming up ---- */

/* T-01, M29, M73 */
static void test_rtcpeer_open_selects_on_nomination(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
  CHECK(rtcpet_to(&rtcpet_a1) == 1 && !rtcpet_look(&rtcpet_b1).has_sel);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  /* and a question to the address */
  CHECK(rtcpet_to(&rtcpet_a1) == 3 && rtcpet_out_n == 3);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  CHECK(rtcpet_calls() == 0);
}

/* T-02, M48: both versions; the last flight goes to the browser. */
static void test_rtcpeer_open_reports_once(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, rtcpet_all);
    rtcpet_to_flight(&rtcpet_b1, v13);
    CHECK(dtlst_c.cert_ok && rtcpet_a.ups == 0);
    rtcpet_to_finished(&rtcpet_b1);
    rtcpet_drop();
    rtcpet_finish(&rtcpet_b1);
    CHECK(rtcpet_a.ups == 1 && dtlst_c.profile == 7);
    CHECK(v13 ? dtlst_c.acks > 0 : dtlst_c.fin_ok);
  }
}

/* T-03, M34 */
static void test_rtcpeer_hello_before_nomination_dropped(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  dtlst_hello();
  CHECK(rtcpet_out_n == 0 && rtcpet_r.counts.stray == 1);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  rtcpet_pump(&rtcpet_b1);
  rtcpet_dtls(&rtcpet_b1, 1);
  CHECK(rtcpet_a.ups == 1);
}

/* T-04, M35, M36 */
static void test_rtcpeer_hello_from_other_address_dropped(void) {
  rtcpet_snap was, now;
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  was = rtcpet_look(&rtcpet_b1);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  rtcpet_b1.at = rtcpet_x;
  dtlst_hello();
  rtcpet_b1.at = rtcpet_a2;
  dtlst_hello();
  now = rtcpet_look(&rtcpet_b1);
  CHECK(rtcpet_same_but_out(&was, &now) && rtcpet_out_n == 0);
}

/* T-05, M41: the timer. */
static void test_rtcpeer_flight_resent(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_to_flight(&rtcpet_b1, 1);
  for (int i = 0; i < 60 && !rtcpet_out_n; i++) {
    rtcpet_now += 50;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
  CHECK(rtcpet_to(&rtcpet_a1) > 0 && rtcpet_out_n == rtcpet_to(&rtcpet_a1));
  rtcpet_drop();
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1);
}

/* T-06, M70: a repeated ClientHello only asks for the flight again. */
static void test_rtcpeer_repeated_hello_keeps_handshake(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_hello_keep(&rtcpet_b1);
  rtcpet_hello_again();
  rtcpet_pump(&rtcpet_b1);
  rtcpet_hello_again();
  CHECK(rtcpet_to(&rtcpet_a1) > 0); /* the flight again */
  rtcpet_drop();
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1);
}

/* T-07, M67, M47 */
static void test_rtcpeer_final_flight_resent_open_once(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_to_flight(&rtcpet_b1, 1);
  rtcpet_to_finished(&rtcpet_b1);
  dtlst_fin(0);
  rtcpet_drop(); /* lost */
  dtlst_c.seq--;
  dtlst_fin(0); /* in a new record, under the same number */
  CHECK(rtcpet_to(&rtcpet_a1) >= 1 && rtcpet_a.ups == 1);
}

/* T-08, M39: a forged ClientHello came first. */
static void test_rtcpeer_other_hello_replaces_unfinished(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  dtlst_c.random[0] ^= 1;
  dtlst_hello();
  CHECK(rtcpet_out_n > 0);
  rtcpet_drop();
  rtcpet_dtls(&rtcpet_b1, 1);
  CHECK(rtcpet_a.ups == 1);
}

/* A stream of different ClientHellos is answered at a bounded rate. */
static void test_rtcpeer_hello_flood_bounded(void) {
  int answered = 0;
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  for (int i = 0; i < 50; i++) {
    dtlst_c.random[1] = (u8)i;
    dtlst_c.seq       = 0;
    dtlst_hello();
    answered += rtcpet_out_n > 0;
    rtcpet_drop();
  }
  CHECK(answered == 11); /* the first, and the burst */
}

/* What DTLS earned by the datagrams it read: three times their octets. It
 * spends none of it, since the address is proven. */
static u64 rtcpet_earned(void) {
  return rtcpet_slot(&rtcpet_b1)->g.dtls.credit;
}

/* A ClientHello counts when it is refused or repeated, too: DTLS reads 20 at
 * once, then 20 per second, and the browser's is among them. */
static void test_rtcpeer_hello_repeats_bounded(void) {
  for (int refused = 0; refused < 2; refused++) {
    dtlst_hello_opt o   = dtlst_opt();
    u64             one = 0;
    o.suites_n          = refused ? 0 : 4;
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, rtcpet_all);
    rtcpet_bytes = 0;
    rtcpet_dtls_start(&rtcpet_b1, 1);
    for (int i = 0; i < 100; i++) {
      rtcpet_now += i == 50 ? 1000 : 0;
      dtlst_c.seq = 0;
      dtlst_hello_with(o);
      one = i ? one : rtcpet_earned();
      rtcpet_drop();
    }
    CHECK(one > 0 && rtcpet_earned() == 40 * one);
    rtcpet_now += 500;
    rtcpet_dtls_start(&rtcpet_b1, 1);
    dtlst_c.random[0] ^= 1; /* the browser's */
    dtlst_hello();
    rtcpet_pump(&rtcpet_b1);
    rtcpet_to_finished(&rtcpet_b1);
    rtcpet_finish(&rtcpet_b1);
    CHECK(rtcpet_a.ups == 1);
  }
}

/* The limit is for what may be a ClientHello: a browser that has answered
 * the flight is past it. */
static void test_rtcpeer_hello_limit_ends(void) {
  rtcpet_stage(2);
  dtlst_cert_cli();
  for (int i = 0; i < 50; i++) {
    rtcpet_feed(&rtcpet_a1, rtcpet_cs("\x16\xfe\xfd garbage"));
  }
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1);
}

/* T-09, M37 */
static void test_rtcpeer_hello_while_up_ignored(void) {
  rtcpet_snap was, now;
  dtlst_cli   c;
  rtcpet_up(rtcpet_all);
  rtcpet_use(&rtcpet_b1);
  c   = dtlst_c;
  was = rtcpet_look(&rtcpet_b1);
  rtcpet_dtls_start(&rtcpet_b1, 1);
  dtlst_hello();
  dtlst_c.random[3] ^= 7;
  dtlst_hello();
  dtlst_c = c;
  now     = rtcpet_look(&rtcpet_b1);
  CHECK(rtcpet_same_but_out(&was, &now));
  rtcpet_drop();
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "on");
  CHECK(rtcpet_a.rtps == 1 && rtcpet_sends(&rtcpet_b1, "x"));
}

/* T-10, M42, M43, M46; then T-11, M76, M72: the same slot still comes up,
 * within its first time. */
static void test_rtcpeer_wrong_fingerprint_never_opens(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    rtcpeer* p;
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, rtcpet_all);
    p = rtcpet_slot(&rtcpet_b1);
    rtcpet_to_flight(&rtcpet_b1, v13);
    dtlst_cert(wired_span_of(dtlsfx_bad_cert, sizeof dtlsfx_bad_cert));
    CHECK(rtcpet_calls() == 0 && !p->g.up && !p->g.in.profile);
    CHECK(dtls_state(&p->g.dtls) == DTLS_HANDSHAKE && p->used);
    CHECK(p->g.dtls.step == 0 && rtcpet_r.counts.handshakes == 1);
    rtcpet_drop();
    rtcpet_dtls(&rtcpet_b1, v13);
    CHECK(rtcpet_a.ups == 1 && rtcpet_a.gones == 0);
    CHECK(p->g.end_ms == 100000 + WIRED_RTC_SETUP_MS);
  }
}

/* T-12, M52 */
static void test_rtcpeer_early_media_not_delivered(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_to_flight(&rtcpet_b1, 0);
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_keys(&rtcpet_b1);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "early");
  dtlst_put_rec(23, 1, rtcpet_cs("early")); /* under 1.2's final keys */
  CHECK(rtcpet_calls() == 0);
  dtlst_fin(0);
  CHECK(rtcpet_a.ups == 1);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "now");
  CHECK(rtcpet_a.rtps == 1);
}

static void rtcpet_refused(const rtcpet_br* b) {
  usz n = rtcpet_out_n;
  CHECK(!rtcpet_sends(b, "x"));
  CHECK(!wired_rtc_send_msg(&rtcpet_r, (usz)b->peer, 1, rtcpet_cs("x")));
  wired_rtc_skip_seq(&rtcpet_r, (usz)b->peer, 0);
  wired_rtc_ask_key(&rtcpet_r, (usz)b->peer, 1);
  CHECK(rtcpet_out_n == n);
}

/* T-13, M63 */
static void test_rtcpeer_send_before_open_refused(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_refused(&rtcpet_b1);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  rtcpet_refused(&rtcpet_b1);
  rtcpet_to_flight(&rtcpet_b1, 1);
  rtcpet_refused(&rtcpet_b1);
}

/* ---- the address ---- */

/* RFC 9147 5.1, 5.8.2: the answer to our check ends the limit of three times
 * and gives DTLS the round trip, a handshake started over included. */
static void test_rtcpeer_first_address_is_asked(void) {
  const dtls* d;
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  d = &rtcpet_slot(&rtcpet_b1)->g.dtls;
  rtcpet_choose(&rtcpet_b1);
  CHECK(!d->reached && rtcpet_slot(&rtcpet_b1)->g.rtt_ms == 0);
  rtcpet_now += 80;
  rtcpet_answer(&rtcpet_b1, &rtcpet_a1);
  CHECK(d->reached && rtcpet_slot(&rtcpet_b1)->g.rtt_ms == 80);
  rtcpet_to_flight(&rtcpet_b1, 1);
  rtcpet_hello_keep(&rtcpet_b1);
  rtcpet_kept[28] ^= 1; /* another ClientHello */
  rtcpet_hello_again();
  CHECK(d->reached);
  CHECK(rtcpet_a.gones == 0);
}

/* ---- strangers ---- */

/* T-14, M21, M22, M23 */
static void test_rtcpeer_unauth_stun_inert(void) {
  static const rtcpet_chk bad[3] = {
      {.nominate = 1, .no_mac = 1},
      {.nominate = 1, .pwd = "wrongwrongwrongwrongwron"},
      {.nominate = 1, .ufrag = "nobodyat"}};
  for (int i = 0; i < 4 * 9; i++) {
    const rtcaddr* from = rtcpet_from[i / 4 % 3];
    rtcpet_snap    was, now;
    rtcpet_stage(i % 4);
    was = rtcpet_look(&rtcpet_b1);
    rtcpet_now += 1000;
    rtcpet_check(&rtcpet_b1, from, bad[i / 12]);
    now = rtcpet_look(&rtcpet_b1);
    CHECK(rtcpet_same_but_out(&was, &now));
    CHECK(rtcpet_out_n <= 1 && rtcpet_out_n == rtcpet_to(from));
    CHECK(rtcpet_out_n == (i / 12 < 2));
  }
}

/* T-15, M49, M50, M51 */
static void test_rtcpeer_garbage_inert(void) {
  static const u8 alert[15] = {21, 0xfe, 0xfd, 0, 0, 0, 0, 0,
                               0,  0,    9,    0, 2, 1, 0}; /* close_notify */
  u8              b[6][64];
  for (int i = 0; i < 6; i++) {
    bytes_memset(b[i], 0x5a, 64);
  }
  b[0][0] = 0x2f; /* DTLS 1.3, epoch 3 */
  b[1][0] = 23;   /* a 1.2 record of epoch 1 */
  be_put_be16(b[1] + 1, 0xfefd);
  be_put_be16(b[1] + 3, 1);
  be_put_be16(b[1] + 11, 64 - 13);
  bytes_memcpy(b[2], alert, 15);
  b[3][0] = 0x80; /* RTP, RTCP */
  b[3][1] = 111;
  b[4][0] = 0x80;
  b[4][1] = 200;
  b[5][0] = 1; /* STUN without the cookie */
  for (int i = 0; i < 4 * 6; i++) {
    rtcpet_snap was, now;
    rtcpet_stage(i % 4);
    was = rtcpet_look(&rtcpet_b1);
    rtcpet_feed(&rtcpet_a1, wired_span_of(b[i / 4], i / 4 == 2 ? 15 : 64));
    rtcpet_feed(&rtcpet_x, wired_span_of(b[i / 4], i / 4 == 2 ? 15 : 64));
    now = rtcpet_look(&rtcpet_b1);
    CHECK(rtcpet_same_but_out(&was, &now) && rtcpet_out_n == 0);
  }
}

/* No length of garbage is too short or too long. */
static void test_rtcpeer_every_length(void) {
  static u8       b[WIRED_RTC_DGRAM_MAX + 2];
  static const u8 first[8] = {0, 1, 22, 0x2f, 0x40, 0x80, 0x90, 0xff};
  rtcpet_up(rtcpet_all);
  for (usz i = 0; i < 8; i++) {
    bytes_memset(b, 0xc8, sizeof b);
    b[0] = first[i];
    for (usz n = 0; n <= sizeof b; n += n < 80 ? 1 : 197) {
      wired_rtc_on_udp(&rtcpet_r, rtcpet_now, &rtcpet_a1, wired_mspan_of(b, n));
      b[0] = first[i];
    }
    wired_rtc_on_udp(
        &rtcpet_r, rtcpet_now, &rtcpet_a1, wired_mspan_of(b, sizeof b));
  }
  CHECK(rtcpet_out_n == 0 && rtcpet_calls() == 1);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "still");
  CHECK(rtcpet_a.rtps == 1);
}

/* ---- consent ---- */

/* T-26, M18, M30, M31, M75 */
static void test_rtcpeer_consent_only_from_selected(void) {
  rtcpet_up(rtcpet_all); /* nominated at 100000 */
  rtcpet_now = 115000;
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  rtcpet_now = 129999;
  wired_rtc_tick(&rtcpet_r, rtcpet_now);
  CHECK(rtcpet_a.gones == 0);
  rtcpet_now = 130000;
  wired_rtc_tick(&rtcpet_r, rtcpet_now);
  CHECK(rtcpet_a.gones == 1 && rtcpet_r.counts.lapsed == 1);
}

/* T-27, M64 */
static void test_rtcpeer_send_at_consent_boundary(void) {
  for (u64 late = 0; late < 2; late++) {
    rtcpet_up(rtcpet_all);
    rtcpet_channel(&rtcpet_b1);
    wired_rtc_tick(&rtcpet_r, 129999 + late); /* only moves the clock */
    CHECK(rtcpet_a.gones == (int)late);
    rtcpet_drop();
    CHECK(rtcpet_sends(&rtcpet_b1, "x") == !late);
    CHECK(
        wired_rtc_send_msg(&rtcpet_r, (usz)rtcpet_b1.peer, 0, rtcpet_cs("x")) ==
        !late);
    CHECK((rtcpet_out_n > 0) == !late);
  }
}

/* T-28, M38, M40, M44 (T-36), M56: what comes at the deadline itself is
 * not processed. */
static void test_rtcpeer_expired_slot_processes_nothing(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_now = 130000;
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "late");
  CHECK(rtcpet_a.rtps == 0 && rtcpet_a.gones == 1 && rtcpet_out_n == 0);
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_to_flight(&rtcpet_b1, 1);
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_drop();
  rtcpet_now = 100000 + WIRED_RTC_SETUP_MS;
  dtlst_fin(0);
  CHECK(rtcpet_a.ups == 0 && rtcpet_a.gones == 1 && rtcpet_out_n == 0);
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  rtcpet_now = 100000 + WIRED_RTC_SETUP_MS;
  rtcpet_dtls_start(&rtcpet_b1, 1);
  dtlst_hello();
  CHECK(rtcpet_a.gones == 1 && rtcpet_out_n == 0);
}

/* T-29, M12, M68 */
static void test_rtcpeer_consent_expiry_closes_silently(void) {
  rtcpet_up(rtcpet_all);
  CHECK(rtcpet_sends(&rtcpet_b1, "x"));
  rtcpet_drop();
  wired_rtc_tick(&rtcpet_r, 130000);
  wired_rtc_tick(&rtcpet_r, 131000);
  CHECK(rtcpet_out_n == 0 && rtcpet_a.gones == 1 && rtcpet_used() == 0);
}

/* A check every 2.5 s, as Chrome sends them, until ms have passed or the
 * peer is gone. repeat = the same 40 again and again, which is more than the
 * agent remembers. @return how long the peer stayed */
static u64 rtcpet_checks_for(u64 ms, int repeat) {
  static u32 i;
  u64        from = rtcpet_now;
  for (; rtcpet_now < from + ms && !rtcpet_a.gones; i++) {
    rtcpet_now += 2500;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    rtcpet_check(
        &rtcpet_b1, &rtcpet_b1.at, (rtcpet_chk){.tx = repeat ? 1 + i % 40 : 0});
    rtcpet_drop();
  }
  return rtcpet_now - from;
}

/* RFC 7675 5.1: a check says that the browser is there only together with
 * something that cannot be repeated. */
static void test_rtcpeer_checks_alone_do_not_last(void) {
  for (int repeat = 0; repeat < 2; repeat++) {
    static u8 was[1400];
    usz       n;
    u64       up;
    rtcpet_up("AV");
    up = rtcpet_now;
    CHECK(rtcpet_checks_for(50000, repeat) == 50000);
    rtcpet_say(&rtcpet_b1, &rtcpet_a1, "here");
    n = rtcpet_pkt_n;
    bytes_memcpy(was, rtcpet_pkt, n);
    CHECK(rtcpet_checks_for(50000, repeat) == 50000);
    rtcpet_feed(&rtcpet_a1, wired_span_of(was, n)); /* the same once more */
    CHECK(rtcpet_checks_for(900000, repeat) == WIRED_RTC_SILENT_MS - 50000);
    CHECK(rtcpet_now == up + 50000 + WIRED_RTC_SILENT_MS);
    CHECK(rtcpet_a.gones == 1 && rtcpet_r.counts.lapsed == 1);
    CHECK(rtcpet_out_n == 0 && rtcpet_used() == 0);
  }
}

/* The answer to a question of ours cannot be repeated either: it counts like
 * media. */
static void test_rtcpeer_path_answer_lasts(void) {
  u64 at;
  rtcpet_up("AV");
  CHECK(rtcpet_checks_for(50000, 0) == 50000);
  rtcpet_move(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  at = rtcpet_now;
  CHECK(rtcpet_checks_for(900000, 0) == WIRED_RTC_SILENT_MS);
  CHECK(rtcpet_now == at + WIRED_RTC_SILENT_MS && rtcpet_a.gones == 1);
}

/* The 120 s begin when the peer comes up, on a host that runs for long and
 * without an answer to a question of ours too. */
static void test_rtcpeer_silence_starts_at_up(void) {
  rtcpet_reset();
  rtcpet_now = 10000000;
  CHECK(rtcpet_accept(&rtcpet_b1, "AV") >= 0);
  rtcpet_choose(&rtcpet_b1);
  rtcpet_dtls(&rtcpet_b1, 1);
  CHECK(rtcpet_a.ups == 1 && !rtcpet_slot(&rtcpet_b1)->g.ice.rtt_ms);
  rtcpet_drop();
  CHECK(rtcpet_checks_for(900000, 0) == WIRED_RTC_SILENT_MS);
  CHECK(rtcpet_a.gones == 1 && rtcpet_r.counts.lapsed == 1);
}

/* A quiet browser with media sends RTCP; one with a channel alone answers
 * the HEARTBEATs of the server (RFC 9260 8.3). */
static void test_rtcpeer_quiet_browser_stays(void) {
  u8         b[64];
  wired_obuf o;
  rtcpet_up("AV");
  for (int i = 0; i < 4; i++) {
    CHECK(rtcpet_checks_for(WIRED_RTC_SILENT_MS - 2500, 0) > 0);
    o = obuf_of(b, sizeof b);
    CHECK(rtcp_put_rr(&o, 1000, 0, 0));
    rtcpet_rtcp(&rtcpet_b1, &o);
  }
  CHECK(rtcpet_a.gones == 0);
  rtcpet_up("d");
  rtcpet_channel(&rtcpet_b1);
  for (u64 t = 0; t < 4 * WIRED_RTC_SILENT_MS; t += 2500) {
    rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
    rtcpet_wait(&rtcpet_b1, 2500);
  }
  CHECK(rtcpet_a.gones == 0 && rtcpet_a.ups == 1);
}

/* T-30, M19, M27 */
static void test_rtcpeer_late_check_does_not_revive(void) {
  wired_obuf o = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  usz        n;
  rtcpet_up(rtcpet_all);
  rtcpet_now = 130000;
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  CHECK(rtcpet_a.gones == 1 && rtcpet_out_n == 0);
  rtcpet_up(rtcpet_all);
  n = rtcpet_offer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp);
  CHECK(!wired_rtc_reoffer(
      &rtcpet_r, 130000, (usz)rtcpet_b1.peer, wired_span_of((u8*)rtcpet_sdp, n),
      &o));
  CHECK(rtcpet_a.gones == 1 && o.len == 0);
}

/* ---- ICE restart ---- */

/* T-31, M15, M20 */
static void test_rtcpeer_restart_keeps_transport(void) {
  rtcpet_br old;
  rtcpet_up(rtcpet_all);
  rtcpet_channel(&rtcpet_b1);
  old = rtcpet_b1;
  rtcpet_restart(&rtcpet_b1);
  CHECK(!wired_cstr_eq(old.srv_ufrag, rtcpet_b1.srv_ufrag));
  CHECK(!wired_cstr_eq(old.srv_pwd, rtcpet_b1.srv_pwd));
  CHECK(rtcpet_b1.ssrc[0] == old.ssrc[0] && rtcpet_b1.ssrc[4] == old.ssrc[4]);
  CHECK(rtcpet_attr(" 1 IN IP4", 0) != 0); /* the next version of o= */
  CHECK(rtcpet_a.ups == 1 && rtcpet_a.gones == 0);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "on");
  CHECK(rtcpet_a.rtps == 1 && rtcpet_sends(&rtcpet_b1, "x"));
  CHECK(wired_rtc_send_msg(
      &rtcpet_r, (usz)rtcpet_b1.peer, 1, rtcpet_cs("still")));
  rtcpet_wait(&rtcpet_b1, 50);
  CHECK(rtcpet_b1.msgs == 1);
  /* and the browser can move under the new credentials */
  rtcpet_move(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-32, M24, as RFC 8445 9 has it: the old credentials keep the old pair
 * going until the browser nominates under the new ones, and no more. */
static void test_rtcpeer_retired_credentials(void) {
  rtcpet_br old;
  rtcpet_up(rtcpet_all);
  old = rtcpet_b1;
  rtcpet_restart(&rtcpet_b1);
  rtcpet_drop();
  rtcpet_nominate(&old, &rtcpet_x);
  CHECK(!rtcpet_look(&rtcpet_b1).has_pend);
  rtcpet_drop();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  rtcpet_now += 1000;
  rtcpet_nominate(&old, &rtcpet_a1);
  CHECK(rtcpet_look(&rtcpet_b1).heard == 100000);
}

/* T-34, M17 */
static void test_rtcpeer_restart_keeps_setup_deadline(void) {
  rtcpet_reset();
  rtcpet_selected(&rtcpet_b1, rtcpet_all);
  for (int i = 0; i < 3; i++) {
    rtcpet_now += 6000;
    rtcpet_restart(&rtcpet_b1);
  }
  wired_rtc_tick(&rtcpet_r, 100000 + WIRED_RTC_SETUP_MS - 1);
  CHECK(rtcpet_a.gones == 0);
  wired_rtc_tick(&rtcpet_r, 100000 + WIRED_RTC_SETUP_MS);
  CHECK(rtcpet_a.gones == 1);
}

/* Another certificate, other sections: not this connection. The agent is
 * as before, and so is the answer buffer. */
static void test_rtcpeer_reoffer_refused(void) {
  static u8  tiny[10];
  wired_obuf o = obuf_of(tiny, sizeof tiny);
  usz        n;
  rtcpet_up(rtcpet_all);
  rtcpet_b1.ufrag[3]++;
  CHECK(!rtcpet_reoffer(&rtcpet_b1, rtcpet_all, dtlsfx_srv_priv));
  CHECK(!rtcpet_reoffer(&rtcpet_b1, "AVVav", dtlsfx_cli_fp));
  CHECK(!rtcpet_reoffer(&rtcpet_b1, "AVVvad", dtlsfx_cli_fp));
  CHECK(!wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, (usz)rtcpet_b1.peer, rtcpet_cs("v=0"), &o));
  n = rtcpet_offer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp);
  CHECK(!wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, (usz)rtcpet_b1.peer,
      wired_span_of((u8*)rtcpet_sdp, n), &o));
  CHECK(o.len == 0);
  CHECK(!wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, (usz)rtcpet_b1.peer + WIRED_RTC_PEERS_MAX,
      wired_span_of((u8*)rtcpet_sdp, n), &o));
  rtcpet_drop();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1); /* under the old credentials */
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_a.gones == 0);
}

/* RFC 8842 5.4, RFC 9429 5.3.2, 5.8.3: the same a=tls-id gets ours again;
 * another one asks for another association, which this peer is not. */
static void test_rtcpeer_reoffer_tls_id(void) {
  char ours[64], again[64];
  rtcpet_reset();
  rtcpet_tls_id = "ABCDEFGHIJKLMNOPQRST";
  rtcpet_connect(&rtcpet_b1, rtcpet_all);
  rtcpet_word(ours, sizeof ours, rtcpet_attr("a=tls-id:", 0));
  CHECK(wired_cstr_len(ours) == RTCPEER_TLS_ID);
  CHECK(rtcpet_reoffer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp));
  rtcpet_word(again, sizeof again, rtcpet_attr("a=tls-id:", 0));
  CHECK(wired_cstr_eq(ours, again));
  rtcpet_tls_id = "ABCDEFGHIJKLMNOPQRSU";
  CHECK(!rtcpet_reoffer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp));
  rtcpet_tls_id = 0;
  CHECK(!rtcpet_reoffer(&rtcpet_b1, rtcpet_all, dtlsfx_cli_fp));
  CHECK(rtcpet_sends(&rtcpet_b1, "still up") && rtcpet_a.gones == 0);
}

/* ---- the end ---- */

/* T-35, M69, M71, M77 */
static void test_rtcpeer_setup_timeout_frees(void) {
  for (int stage = 0; stage < 3; stage++) {
    rtcpet_stage(stage);
    wired_rtc_tick(&rtcpet_r, 100000 + WIRED_RTC_SETUP_MS - 1);
    CHECK(rtcpet_a.gones == 0);
    rtcpet_drop();
    wired_rtc_tick(&rtcpet_r, 100000 + WIRED_RTC_SETUP_MS);
    CHECK(rtcpet_a.gones == 1 && rtcpet_a.gone[0] == (usz)rtcpet_b1.peer);
    CHECK(rtcpet_a.ups == 0 && rtcpet_out_n == 0 && rtcpet_used() == 0);
    CHECK(rtcpet_r.counts.timeouts == 1);
  }
}

/* T-37, M06, M62: close_notify, and a protected fatal alert. */
static void test_rtcpeer_peer_close_closes(void) {
  for (u8 fatal = 0; fatal < 2; fatal++) {
    const u8 alert[2] = {(u8)(1 + fatal), (u8)(fatal * 40)};
    rtcpet_up(rtcpet_all);
    rtcpet_use(&rtcpet_b1);
    dtlst_put_rec(21, dtlst_c.tx, wired_span_of(alert, 2));
    CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 0);
    rtcpet_drop();
    wired_rtc_tick(&rtcpet_r, rtcpet_now + 5000);
    CHECK(rtcpet_out_n == 0 && rtcpet_a.gones == 1);
  }
}

/* T-38, M13 */
static void test_rtcpeer_app_close_by_phase(void) {
  for (int stage = 0; stage < 4; stage++) {
    rtcpet_stage(stage);
    wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
    CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 0);
    CHECK((rtcpet_out_n > 0) == (stage == 3));
    CHECK(rtcpet_to(&rtcpet_a1) == rtcpet_out_n);
    rtcpet_pump(&rtcpet_b1);
    CHECK(stage < 3 || dtlst_c.alert == 0);
  }
}

/* T-39, M07, M66 */
static void test_rtcpeer_closed_slot_silent(void) {
  rtcpet_up(rtcpet_all);
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
  rtcpet_drop();
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
  rtcpet_refused(&rtcpet_b1);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "x");
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  rtcpet_use(&rtcpet_b1);
  dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("x"));
  CHECK(rtcpet_out_n == 0 && rtcpet_calls() == 2);
}

/* T-40, M10, M11 */
static void test_rtcpeer_shutdown_refuses_offers(void) {
  for (int stage = 0; stage < 4; stage++) {
    rtcpet_stage(stage);
    wired_rtc_stop(&rtcpet_r, rtcpet_now);
    CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 0);
    CHECK(rtcpet_accept(&rtcpet_b2, rtcpet_all) == -1 && rtcpet_ans_n == 0);
    CHECK(rtcpet_used() == 0);
  }
}

static int rtcpet_zero(const void* p, usz n) {
  u8 d = 0;
  for (usz i = 0; i < n; i++) {
    d |= ((const u8*)p)[i];
  }
  return d == 0;
}

/* T-41, M09, M14; T-42, M01 to M05: the next peer in the slot. */
static void test_rtcpeer_reused_slot_is_clean(void) {
  rtcpeer*  p;
  rtcpet_br old;
  rtcpet_up(rtcpet_all);
  rtcpet_channel(&rtcpet_b1);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  old = rtcpet_b1;
  p   = rtcpet_slot(&rtcpet_b1);
  rtcpet_now += 1000;
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
  CHECK(rtcpet_zero(&p->g, sizeof p->g) && rtcpet_zero(&p->dc, sizeof p->dc));
  CHECK(rtcpet_a.gones == 1);
  rtcpet_browser(&rtcpet_b1, &rtcpet_a1, "Br1u");
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  CHECK(rtcpet_slot(&rtcpet_b1) == p && rtcpet_b1.peer != old.peer);
  CHECK(!wired_cstr_eq(old.srv_ufrag, rtcpet_b1.srv_ufrag));
  CHECK(!wired_cstr_eq(old.srv_pwd, rtcpet_b1.srv_pwd));
  CHECK(old.ssrc[0] != rtcpet_b1.ssrc[0]);
  CHECK(!rtcpet_look(&rtcpet_b1).has_sel && !p->g.up && !p->g.chan_ok);
  CHECK(p->g.end_ms == rtcpet_now + WIRED_RTC_SETUP_MS);
}

/* T-43, M53: the old browser goes on at the same address. T-44, M08, M65:
 * and so does the application with the old handle. */
static void test_rtcpeer_old_generation_inert(void) {
  static rtcpet_br old;
  rtcpet_snap      was, now;
  rtcpet_up(rtcpet_all);
  rtcpet_use(&rtcpet_b2);
  old = rtcpet_b1;
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
  rtcpet_browser(&rtcpet_b1, &rtcpet_a1, "Br1u");
  rtcpet_connect(&rtcpet_b1, rtcpet_all);
  rtcpet_drop();
  was = rtcpet_look(&rtcpet_b1);
  rtcpet_nominate(&old, &rtcpet_a1);
  rtcpet_say(&old, &rtcpet_a1, "x");
  rtcpet_use(&old);
  dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("x"));
  dtlst_put_rec(21, dtlst_c.tx, wired_span_of((const u8*)"\1\0", 2));
  rtcpet_refused(&old);
  wired_rtc_close(&rtcpet_r, (usz)old.peer);
  now = rtcpet_look(&rtcpet_b1);
  CHECK(rtcpet_same_but_out(&was, &now) && rtcpet_out_n <= 1);
  rtcpet_cur = 0;
}

/* ---- callbacks that call ---- */

static void rtcpet_close_it(usz peer) { wired_rtc_close(&rtcpet_r, peer); }

static void rtcpet_close_twice(usz peer) {
  CHECK(wired_rtc_send_rtp(&rtcpet_r, peer, 0, 1, 0, rtcpet_cs("x")));
  rtcpet_close_it(peer);
  rtcpet_close_it(peer);
  CHECK(!wired_rtc_send_rtp(&rtcpet_r, peer, 0, 1, 0, rtcpet_cs("x")));
  CHECK(rtcpet_a.gones == 0); /* it ends when this returns */
}

/* T-45: in on_up, on_rtp and on_msg. */
static void test_rtcpeer_reentrant_close(void) {
  rtcpet_reset();
  rtcpet_in_up = rtcpet_close_twice;
  rtcpet_connect(&rtcpet_b1, rtcpet_all);
  CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 0);
  rtcpet_up(rtcpet_all);
  rtcpet_in_rtp = rtcpet_close_twice;
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "x");
  CHECK(rtcpet_a.rtps == 1 && rtcpet_a.gones == 1 && rtcpet_used() == 0);
  rtcpet_up(rtcpet_all);
  rtcpet_channel(&rtcpet_b1);
  rtcpet_in_msg = rtcpet_close_twice;
  for (int i = 0; i < 2; i++) {
    (void)rtcdc_send(
        &rtcpet_b1.dc, rtcpet_now, (u16)rtcpet_b1.chan, 1, rtcpet_cs("bye"),
        rtcpet_dio(&rtcpet_b1));
  }
  CHECK(rtcpet_a.msgs == 1 && rtcpet_a.gones == 1 && rtcpet_used() == 0);
}

static void rtcpet_offer_again(usz peer) {
  rtcpet_in_gone = 0;
  rtcpet_browser(&rtcpet_b1, &rtcpet_a1, "Br1u");
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  CHECK((usz)rtcpet_b1.peer != peer);
  CHECK(!wired_rtc_send_rtp(&rtcpet_r, peer, 0, 1, 0, rtcpet_cs("x")));
  wired_rtc_close(&rtcpet_r, peer);
}

/* T-46: a new offer inside on_gone, for each way a peer ends. */
static void test_rtcpeer_reentrant_offer_in_close(void) {
  for (int how = 0; how < 3; how++) {
    rtcpet_up(rtcpet_all);
    rtcpet_in_gone = rtcpet_offer_again;
    if (how == 0) {
      wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
    } else if (how == 1) {
      wired_rtc_tick(&rtcpet_r, rtcpet_now = 130000);
    } else {
      dtlst_put_rec(21, dtlst_c.tx, wired_span_of((const u8*)"\1\0", 2));
    }
    CHECK(rtcpet_a.gones == 1 && rtcpet_used() == 1);
    rtcpet_drop();
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
    rtcpet_pump(&rtcpet_b1);
    rtcpet_dtls(&rtcpet_b1, 1);
    CHECK(rtcpet_a.ups == 2);
  }
}

/* A callback for one peer ends another one. */
static void rtcpet_close_b2(usz peer) {
  (void)peer;
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b2.peer);
  CHECK(rtcpet_a.gones == 1);
}

static void test_rtcpeer_closes_another(void) {
  rtcpet_reset();
  rtcpet_connect(&rtcpet_b1, rtcpet_all);
  rtcpet_connect(&rtcpet_b2, rtcpet_all);
  rtcpet_in_rtp = rtcpet_close_b2;
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "x");
  CHECK(rtcpet_a.gone[0] == (usz)rtcpet_b2.peer && rtcpet_used() == 1);
}

/* ---- the table ---- */

/* T-47: full; then a peer whose time is over makes room. */
static void test_rtcpeer_table_full_refuses(void) {
  rtcpet_reset();
  for (int i = 0; i < RTCPET_PEERS; i++) {
    CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) == i);
  }
  CHECK(rtcpet_accept(&rtcpet_b2, rtcpet_all) == -1 && rtcpet_ans_n == 0);
  CHECK(rtcpet_calls() == 0 && rtcpet_r.counts.refused == 1);
  rtcpet_now += WIRED_RTC_SETUP_MS;
  CHECK(rtcpet_accept(&rtcpet_b2, rtcpet_all) == WIRED_RTC_PEERS_MAX);
  CHECK(rtcpet_a.gones == RTCPET_PEERS && rtcpet_used() == 1);
}

/* T-48: b2 claims b1's address, before and after b2 is up; whoever of the
 * two comes first in the table. */
static void test_rtcpeer_shared_address_tries_all_slots(void) {
  for (int order = 0; order < 2; order++) {
    rtcpet_br* first = order ? &rtcpet_b2 : &rtcpet_b1;
    rtcpet_br* other = order ? &rtcpet_b1 : &rtcpet_b2;
    rtcpet_reset();
    rtcpet_b2.at = rtcpet_a1;
    CHECK(rtcpet_accept(first, rtcpet_all) == 0);
    CHECK(rtcpet_accept(other, rtcpet_all) == 1);
    rtcpet_nominate(&rtcpet_b2, &rtcpet_a1);
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
    rtcpet_drop();
    rtcpet_b2.at = rtcpet_x; /* b1 alone reads what comes to a1 */
    rtcpet_dtls_start(&rtcpet_b1, 1);
    dtlst_hello();
    /* both answer the hello; only b1's own flight fits what it knows */
    CHECK(rtcpet_slot(&rtcpet_b1)->g.hello_any);
    CHECK(rtcpet_slot(&rtcpet_b2)->g.hello_any);
  }
  rtcpet_reset();
  rtcpet_connect(&rtcpet_b1, rtcpet_all);
  rtcpet_b2.at = rtcpet_a1;
  rtcpet_connect(&rtcpet_b2, rtcpet_all);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "one");
  CHECK(rtcpet_a.rtps == 1 && rtcpet_a.peer == (usz)rtcpet_b1.peer);
  rtcpet_say(&rtcpet_b2, &rtcpet_a1, "two");
  CHECK(rtcpet_a.rtps == 2 && rtcpet_a.peer == (usz)rtcpet_b2.peer);
  rtcpet_use(&rtcpet_b2); /* and DTLS: b2 alone ends */
  dtlst_put_rec(21, dtlst_c.tx, wired_span_of((const u8*)"\1\0", 2));
  CHECK(rtcpet_a.gones == 1 && rtcpet_a.gone[0] == (usz)rtcpet_b2.peer);
}

/* T-50: a clock that stands, goes back and jumps. */
static void test_rtcpeer_clock_edges(void) {
  rtcpet_up(rtcpet_all);
  wired_rtc_tick(&rtcpet_r, 5);
  wired_rtc_tick(&rtcpet_r, 0);
  CHECK(rtcpet_r.now_ms == 100000 && rtcpet_a.gones == 0);
  wired_rtc_tick(&rtcpet_r, (u64)1 << 60);
  CHECK(rtcpet_a.gones == 1);
}

/* T-51: the answer to the shortest request that gets one. */
static void test_rtcpeer_stun_answer_size_bounded(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_check(&rtcpet_b1, &rtcpet_x, (rtcpet_chk){.no_mac = 1});
  CHECK(rtcpet_out_n == 1 && rtcpet_out[0].n <= 3 * rtcpet_req_n);
  for (int i = 0; i < 100; i++) {
    rtcpet_check(&rtcpet_b1, &rtcpet_x, (rtcpet_chk){.no_mac = 1});
  }
  CHECK(rtcpet_out_n == 20 && rtcpet_r.counts.stun_muted == 81);
  rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
  CHECK(rtcpet_out_n == 21); /* the browser is still answered */
}

static void test_rtcpeer_opening(void) {
  test_rtcpeer_open_selects_on_nomination();
  test_rtcpeer_open_reports_once();
  test_rtcpeer_hello_before_nomination_dropped();
  test_rtcpeer_hello_from_other_address_dropped();
  test_rtcpeer_flight_resent();
  test_rtcpeer_repeated_hello_keeps_handshake();
  test_rtcpeer_final_flight_resent_open_once();
  test_rtcpeer_other_hello_replaces_unfinished();
  test_rtcpeer_hello_flood_bounded();
  test_rtcpeer_hello_repeats_bounded();
  test_rtcpeer_hello_limit_ends();
  test_rtcpeer_hello_while_up_ignored();
  test_rtcpeer_wrong_fingerprint_never_opens();
  test_rtcpeer_early_media_not_delivered();
  test_rtcpeer_send_before_open_refused();
}

static void test_rtcpeer_paths(void) {
  test_rtcpeer_first_address_is_asked();
  test_rtcpeer_unauth_stun_inert();
  test_rtcpeer_garbage_inert();
  test_rtcpeer_every_length();
}

static void test_rtcpeer_consent(void) {
  test_rtcpeer_consent_only_from_selected();
  test_rtcpeer_send_at_consent_boundary();
  test_rtcpeer_expired_slot_processes_nothing();
  test_rtcpeer_consent_expiry_closes_silently();
  test_rtcpeer_checks_alone_do_not_last();
  test_rtcpeer_path_answer_lasts();
  test_rtcpeer_silence_starts_at_up();
  test_rtcpeer_quiet_browser_stays();
  test_rtcpeer_late_check_does_not_revive();
  test_rtcpeer_restart_keeps_transport();
  test_rtcpeer_retired_credentials();
  test_rtcpeer_restart_keeps_setup_deadline();
  test_rtcpeer_reoffer_refused();
  test_rtcpeer_reoffer_tls_id();
}

static void test_rtcpeer_ending(void) {
  test_rtcpeer_setup_timeout_frees();
  test_rtcpeer_peer_close_closes();
  test_rtcpeer_app_close_by_phase();
  test_rtcpeer_closed_slot_silent();
  test_rtcpeer_shutdown_refuses_offers();
  test_rtcpeer_reused_slot_is_clean();
  test_rtcpeer_old_generation_inert();
  test_rtcpeer_reentrant_close();
  test_rtcpeer_reentrant_offer_in_close();
  test_rtcpeer_closes_another();
  test_rtcpeer_table_full_refuses();
  test_rtcpeer_shared_address_tries_all_slots();
  test_rtcpeer_clock_edges();
  test_rtcpeer_stun_answer_size_bounded();
}

void test_rtcpeer(void) {
  test_rtcpeer_opening();
  test_rtcpeer_paths();
  test_rtcpeer_consent();
  test_rtcpeer_ending();
  dtlst_to = 0;
}
