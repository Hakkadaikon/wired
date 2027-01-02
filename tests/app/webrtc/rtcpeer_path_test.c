#include "app/webrtc/rtcpeer_fixture.h"

/* Which address the peer sends to: the rows of
 * tasks/test-design/RtcPeer.md about the path. One deviation: a check
 * without nomination may propose an address during the handshake too, after
 * the same silence (T-63). */

static int rtcpet_no_pending(const rtcpet_br* b) {
  return !rtcpet_look(b).has_pend;
}

/* b nominates from `to`, where our request reaches it. */
static void rtcpet_propose(rtcpet_br* b, const rtcaddr* to) {
  b->asked = 0;
  b->at    = *to;
  rtcpet_drop();
  rtcpet_nominate(b, to);
  rtcpet_pump(b);
  CHECK(b->asked == 1 && rtcpet_pending_is(b, to));
}

/* T-16's other address, with the sizes of what it got and sent. */
static usz rtcpet_stun_to(const rtcaddr* a) {
  usz n = 0;
  for (usz k = 0; k < rtcpet_out_n; k++) {
    if (rtcaddr_eq(&rtcpet_out[k].to, a)) {
      CHECK(rtcpet_out[k].b[0] < 4); /* nothing but STUN */
      n += rtcpet_out[k].n;
    }
  }
  return n;
}

/* ---- captured and forged nominations ---- */

/* T-16, M28: with the right HMAC, from elsewhere. Nothing but the STUN
 * answers and the path check goes there, at most three times what came. */
static void test_rtcpeer_copied_nomination_only_pending(void) {
  usz got, sent = 0;
  rtcpet_up(rtcpet_all);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  got = rtcpet_req_n;
  CHECK(rtcpet_pending_is(&rtcpet_b1, &rtcpet_x));
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  for (int i = 0; i < 300; i++) {
    rtcpet_now += 10;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    CHECK(rtcpet_sends(&rtcpet_b1, "x"));
    sent += rtcpet_stun_to(&rtcpet_x);
    rtcpet_drop();
  }
  CHECK(sent > 0 && sent <= 3 * got && rtcpet_no_pending(&rtcpet_b1));
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  wired_rtc_close(&rtcpet_r, (usz)rtcpet_b1.peer);
  CHECK(rtcpet_out_n > 0 && rtcpet_to(&rtcpet_a1) == rtcpet_out_n);
}

/* T-56, M81: the victim of a stolen address does not know the password, and
 * neither does the attacker get the transaction; a wrong answer moves nothing.
 */
static void test_rtcpeer_victim_answers_wrong(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_b1.at = rtcpet_x;
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.asked == 1);
  rtcpet_answer_with(&rtcpet_b1, &rtcpet_x, "wrongwrongwrongwrong");
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2); /* right, from elsewhere */
  rtcpet_b1.ask[12] ^= 1;
  rtcpet_answer(&rtcpet_b1, &rtcpet_x); /* another transaction */
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  rtcpet_b1.ask[12] ^= 1;
  rtcpet_answer(&rtcpet_b1, &rtcpet_x);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_x));
}

/* T-17, M25, M26, M74 */
static void test_rtcpeer_replayed_stun_inert(void) {
  rtcpet_snap was, now;
  rtcpet_up(rtcpet_all);
  rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){.nominate = 1, .tx = 900});
  rtcpet_now += 5000;
  for (usz i = 0; i < 3; i++) {
    rtcpet_drop();
    was = rtcpet_look(&rtcpet_b1);
    rtcpet_check(
        &rtcpet_b1, rtcpet_from[i], (rtcpet_chk){.nominate = 1, .tx = 900});
    now = rtcpet_look(&rtcpet_b1);
    CHECK(rtcpet_same_but_out(&was, &now));
    CHECK(rtcpet_out_n <= 1 && rtcpet_to(rtcpet_from[i]) == rtcpet_out_n);
  }
  rtcpet_reset(); /* before any selection */
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){.tx = 901});
  rtcpet_check(&rtcpet_b1, &rtcpet_x, (rtcpet_chk){.nominate = 1, .tx = 901});
  CHECK(!rtcpet_look(&rtcpet_b1).has_sel);
}

/* T-18, M54; T-19, M55, M61 */
static void test_rtcpeer_replayed_record_inert(void) {
  rtcpet_snap was, now;
  static u8   srtp_dg[1400];
  usz         n;
  rtcpet_up(rtcpet_all);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "one");
  n = rtcpet_pkt_n;
  bytes_memcpy(srtp_dg, rtcpet_pkt, n);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  rtcpet_drop();
  was = rtcpet_look(&rtcpet_b1);
  rtcpet_feed(&rtcpet_a1, wired_span_of(srtp_dg, n));
  rtcpet_feed(&rtcpet_x, wired_span_of(srtp_dg, n));
  now = rtcpet_look(&rtcpet_b1);
  CHECK(rtcpet_same_but_out(&was, &now) && rtcpet_out_n == 0);
  CHECK(rtcpet_r.counts.replayed == 2 && rtcpet_r.counts.srtp_bad == 0);
  /* a new number whose tag does not match (RFC 3711 3.3) */
  srtp_dg[3]++;
  rtcpet_feed(&rtcpet_a1, wired_span_of(srtp_dg, n));
  CHECK(rtcpet_r.counts.replayed == 2 && rtcpet_r.counts.srtp_bad == 1);
}

static void test_rtcpeer_unnominated_source_dropped(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_say(&rtcpet_b1, &rtcpet_a2, "from nowhere");
  CHECK(rtcpet_a.rtps == 0 && rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  CHECK(rtcpet_r.counts.stray == 1);
}

/* ---- during the handshake ---- */

/* T-20, M45, M89: the handshake goes on over the move, and only that. */
static void test_rtcpeer_address_change_mid_handshake(void) {
  for (int v13 = 0; v13 < 2; v13++) {
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, rtcpet_all);
    rtcpet_to_flight(&rtcpet_b1, v13);
    rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
    rtcpet_to_finished(&rtcpet_b1); /* from a2, not proven yet */
    CHECK(rtcpet_slot(&rtcpet_b1)->g.dtls.step == 0);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1) && rtcpet_calls() == 0);
    rtcpet_reset();
    rtcpet_selected(&rtcpet_b1, rtcpet_all);
    rtcpet_to_flight(&rtcpet_b1, v13);
    rtcpet_move(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
    rtcpet_to_finished(&rtcpet_b1);
    rtcpet_finish(&rtcpet_b1);
    CHECK(rtcpet_a.ups == 1 && rtcpet_b1.rtcp_n + rtcpet_b1.bad == 0);
    CHECK(rtcpet_sends(&rtcpet_b1, "x") && rtcpet_to(&rtcpet_a2) == 1);
  }
}

/* T-60, M79: a client that took the flight at a1 points at x and sends its
 * Finished as if from there. */
static void test_rtcpeer_address_swap_before_finished(void) {
  rtcpet_stage(2);
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_drop();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  rtcpet_b1.at = rtcpet_x;
  dtlst_fin(0);
  CHECK(rtcpet_a.ups == 0 && rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  for (int i = 0; i < 500; i++) {
    (void)rtcpet_stun_to(&rtcpet_x);
    rtcpet_drop();
    rtcpet_now += 10;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
  CHECK(rtcpet_a.ups == 0);
}

/* T-69: what an unproven address gets, the flight at the first and the
 * requests at the next, is at most three times what came from it. */
static void test_rtcpeer_unconfirmed_output_capped(void) {
  usz got, sent = 0;
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  rtcpet_choose(&rtcpet_b1); /* no answer */
  rtcpet_wait(&rtcpet_b1, ICELITE_PROBE_LIFE_MS);
  rtcpet_bytes = 0;
  rtcpet_hello_keep(&rtcpet_b1);
  rtcpet_hello_again();
  rtcpet_hello_again();
  for (int i = 0; i < 1000; i++) {
    rtcpet_drop();
    rtcpet_now += 10;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
  CHECK(rtcpet_bytes > 0 && rtcpet_bytes <= 3 * 2 * rtcpet_kept_n);
  rtcpet_drop();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  got = rtcpet_req_n;
  for (int i = 0; i < 400; i++) {
    sent += rtcpet_stun_to(&rtcpet_x);
    rtcpet_drop();
    rtcpet_now += 10;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
  CHECK(sent > got && sent <= 3 * got);
}

/* T-63 as built: silence of the selected address counts from its last check
 * then, and before the first selection there is none. */
static void test_rtcpeer_unnominated_probe_in_handshake(void) {
  rtcpet_stage(0);
  rtcpet_now += 5000;
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  CHECK(!rtcpet_look(&rtcpet_b1).has_sel && rtcpet_no_pending(&rtcpet_b1));
  rtcpet_stage(2);
  rtcpet_now += ICELITE_QUIET_MS - 1;
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  CHECK(rtcpet_no_pending(&rtcpet_b1));
  rtcpet_now += 1;
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_drop();
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1) && rtcpet_b1.asked == 1);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1 && rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* RFC 9147 5.8.2: the flight got lost on the old address until its timer was
 * seconds long. The new one gets it as soon as it has answered. */
static void test_rtcpeer_flight_follows_address(void) {
  rtcpet_stage(2);
  for (int i = 0; i < 64; i++) { /* 3.2 s: the next one is due at 6.3 s */
    rtcpet_now += 50;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
  rtcpet_drop();
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  rtcpet_pump(&rtcpet_b1);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  rtcpet_drop();
  wired_rtc_tick(&rtcpet_r, rtcpet_now);
  CHECK(rtcpet_to(&rtcpet_a2) > 0 && rtcpet_out_n == rtcpet_to(&rtcpet_a2));
  rtcpet_drop();
  rtcpet_to_finished(&rtcpet_b1);
  rtcpet_finish(&rtcpet_b1);
  CHECK(rtcpet_a.ups == 1);
}

/* ---- a new address proves itself ---- */

/* T-21, M59, M60, M61, M85: the path follows the browser's answer, both ways,
 * and media that is on its way is not lost meanwhile. */
static void test_rtcpeer_path_follows_probe_answer(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  rtcpet_say(&rtcpet_b1, &rtcpet_a2, "moving");
  CHECK(rtcpet_a.rtps == 1);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1)); /* data is no proof */
  rtcpet_drop();
  rtcpet_b1.at = rtcpet_a2;
  dtlst_c.seq--;
  dtlst_fin(0); /* again: its answer goes to a1 */
  CHECK(rtcpet_to(&rtcpet_a1) > 0 && rtcpet_to(&rtcpet_a2) == 0);
  rtcpet_drop();
  CHECK(rtcpet_sends(&rtcpet_b1, "x") && rtcpet_to(&rtcpet_a1) == 1);
  rtcpet_drop();
  rtcpet_now += 60;
  wired_rtc_tick(&rtcpet_r, rtcpet_now);
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.asked == 1);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  CHECK(!rtcpet_look(&rtcpet_b1).has_pend);
  CHECK(rtcpet_sends(&rtcpet_b1, "x") && rtcpet_to(&rtcpet_a2) == 1);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "late");
  CHECK(rtcpet_a.rtps == 1); /* the old address is none any more */
}

/* T-61, M90, M93, M94, M99: Firefox behind a NAT that gave it a new port:
 * its checks come from there without a nomination. What a1 sent last is a
 * check, media or a DTLS record. */
static void test_rtcpeer_silent_path_probes_unnominated(void) {
  for (int how = 0; how < 3; how++) {
    u64 heard;
    rtcpet_up(rtcpet_all);
    rtcpet_now += 1000;
    if (how == 0) {
      rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
    } else if (how == 1) {
      rtcpet_say(&rtcpet_b1, &rtcpet_a1, "last");
    } else {
      dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("last"));
    }
    rtcpet_drop();
    heard        = rtcpet_look(&rtcpet_b1).heard;
    rtcpet_b1.at = rtcpet_a2;
    rtcpet_now += ICELITE_QUIET_MS - 1;
    rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
    CHECK(rtcpet_no_pending(&rtcpet_b1) && rtcpet_out_n == 1);
    rtcpet_now += 1;
    rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
    rtcpet_pump(&rtcpet_b1);
    CHECK(rtcpet_b1.asked == 1 && rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
    CHECK(rtcpet_look(&rtcpet_b1).heard == heard);
    rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
    rtcpet_say(&rtcpet_b1, &rtcpet_a2, "on");
    CHECK(rtcpet_a.rtps == (how == 1) + 1);
  }
}

/* b1 is up, a1 has been silent for 2 s, and a2 is asked for a check
 * without nomination. */
static void rtcpet_silent_probe(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_now += ICELITE_QUIET_MS;
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  rtcpet_pump(&rtcpet_b1);
  CHECK(rtcpet_b1.asked == 1 && rtcpet_pending_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-62, M95: only the selected address ends its silence. */
static void test_rtcpeer_silence_counts_selected_only(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_now += ICELITE_QUIET_MS;
  rtcpet_say(&rtcpet_b1, &rtcpet_a2, "x");
  rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
  CHECK(rtcpet_pending_is(&rtcpet_b1, &rtcpet_a2) && rtcpet_a.rtps == 0);
}

/* T-64, M100 */
static void test_rtcpeer_replayed_check_starts_no_probe(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){.tx = 950});
  rtcpet_now += 5000;
  rtcpet_drop();
  rtcpet_check(&rtcpet_b1, &rtcpet_x, (rtcpet_chk){.tx = 950});
  CHECK(rtcpet_no_pending(&rtcpet_b1) && rtcpet_out_n <= 1);
}

/* T-65, M98 */
static void test_rtcpeer_heard_path_ends_silent_probe(void) {
  for (int media = 0; media < 2; media++) {
    rtcpet_silent_probe();
    if (media) {
      rtcpet_say(&rtcpet_b1, &rtcpet_a1, "here");
    } else {
      rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
    }
    CHECK(rtcpet_no_pending(&rtcpet_b1));
    rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
    rtcpet_now += ICELITE_QUIET_MS - 1;
    rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
    CHECK(rtcpet_no_pending(&rtcpet_b1));
  }
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "here");
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-66, M91 */
static void test_rtcpeer_unnominated_never_supersedes(void) {
  for (int silent = 0; silent < 2; silent++) {
    if (silent) {
      rtcpet_silent_probe();
    } else {
      rtcpet_up(rtcpet_all);
      rtcpet_now += ICELITE_QUIET_MS;
      rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
    }
    rtcpet_check(&rtcpet_b1, &rtcpet_x, (rtcpet_chk){0});
    CHECK(rtcpet_pending_is(&rtcpet_b1, &rtcpet_a2));
    rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  }
}

/* T-67, M96, M97 */
static void test_rtcpeer_nomination_upgrades_silent_probe(void) {
  rtcpet_silent_probe();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  rtcpet_say(&rtcpet_b1, &rtcpet_a1, "here");
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2); /* to the first request */
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  rtcpet_silent_probe();
  rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
  CHECK(rtcpet_pending_is(&rtcpet_b1, &rtcpet_x));
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  rtcpet_answer(&rtcpet_b1, &rtcpet_x);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
}

/* A browser that checks two working paths and uses one of them, with media,
 * with data or with its checks alone. */
static void test_rtcpeer_two_paths_do_not_flap(void) {
  for (int how = 0; how < 3; how++) {
    rtcpet_up(rtcpet_all);
    for (int i = 0; i < 40; i++) {
      rtcpet_now += 1500;
      if (how == 0) {
        rtcpet_say(&rtcpet_b1, &rtcpet_a1, "x");
      } else if (how == 1) {
        rtcpet_use(&rtcpet_b1);
        dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("x"));
      }
      if (how == 2 || i % 4 == 0) {
        rtcpet_check(&rtcpet_b1, &rtcpet_a1, (rtcpet_chk){0});
      }
      rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0});
      CHECK(!rtcpet_look(&rtcpet_b1).has_pend);
      rtcpet_drop();
    }
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1) && rtcpet_a.gones == 0);
  }
}

/* T-22, M33 */
static void test_rtcpeer_renominated_path_clears_pending(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  rtcpet_pump(&rtcpet_b1);
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a1);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  CHECK(!rtcpet_look(&rtcpet_b1).has_pend);
}

/* T-23, M32: the answer is consent, from when it came. */
static void test_rtcpeer_confirmed_path_starts_consent(void) {
  for (u64 late = 0; late < 2; late++) {
    rtcpet_up(rtcpet_all);
    rtcpet_now += 25000;
    rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
    rtcpet_now += 1000;
    rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
    rtcpet_now += 29999 + late;
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    CHECK(rtcpet_sends(&rtcpet_b1, "x") == !late);
    CHECK(rtcpet_a.gones == (int)late);
  }
}

/* T-24, M57 */
static void test_rtcpeer_expired_probe_not_followed(void) {
  for (u64 late = 0; late < 2; late++) {
    rtcpet_up(rtcpet_all);
    rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
    rtcpet_now += ICELITE_PROBE_LIFE_MS - 1 + late;
    rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    CHECK(rtcpet_selected_is(&rtcpet_b1, late ? &rtcpet_a1 : &rtcpet_a2));
    rtcpet_say(&rtcpet_b1, &rtcpet_a2, "x");
    CHECK(rtcpet_a.rtps == !late);
  }
}

/* The transaction of our last request. */
typedef struct {
  u8 b[12];
} rtcpet_tx;

static rtcpet_tx rtcpet_asked(const rtcpet_br* b) {
  rtcpet_tx t;
  bytes_memcpy(t.b, b->ask + 8, 12);
  return t;
}

static int rtcpet_tx_eq(rtcpet_tx a, rtcpet_tx b) {
  return bytes_span_eq(wired_span_of(a.b, 12), wired_span_of(b.b, 12));
}

/* T-25, M78 */
static void test_rtcpeer_renominated_pending_keeps_probe(void) {
  rtcpet_tx t;
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  t = rtcpet_asked(&rtcpet_b1);
  for (int i = 0; i < 2; i++) {
    rtcpet_now += 300;
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
    rtcpet_pump(&rtcpet_b1);
  }
  CHECK(rtcpet_b1.asked == 3 && rtcpet_tx_eq(t, rtcpet_asked(&rtcpet_b1)));
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-52, M84: lost requests are sent again, a limited number of times. */
static void test_rtcpeer_lost_probe_resent(void) {
  rtcpet_tx t;
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  t = rtcpet_asked(&rtcpet_b1);
  for (int i = 0; i < 90; i++) {
    rtcpet_now += 10;
    rtcpet_check(&rtcpet_b1, &rtcpet_a2, (rtcpet_chk){0}); /* credit */
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    rtcpet_pump(&rtcpet_b1);
    CHECK(rtcpet_tx_eq(t, rtcpet_asked(&rtcpet_b1)));
  }
  CHECK(rtcpet_b1.asked == ICELITE_PROBES);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-53, M87 */
static void test_rtcpeer_expired_probe_renewed(void) {
  rtcpet_tx t;
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  t = rtcpet_asked(&rtcpet_b1);
  rtcpet_now += ICELITE_PROBE_LIFE_MS;
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  CHECK(!rtcpet_tx_eq(t, rtcpet_asked(&rtcpet_b1)));
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

/* T-54, M80, M83 */
static void test_rtcpeer_newer_nomination_supersedes_probe(void) {
  static rtcpet_br was;
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  was = rtcpet_b1;
  rtcpet_propose(&rtcpet_b1, &rtcpet_x);
  CHECK(!rtcpet_tx_eq(rtcpet_asked(&was), rtcpet_asked(&rtcpet_b1)));
  rtcpet_answer(&was, &rtcpet_a2);
  rtcpet_answer(&was, &rtcpet_x);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  CHECK(rtcpet_pending_is(&rtcpet_b1, &rtcpet_x));
}

/* T-55, M58 */
static void test_rtcpeer_answer_source_must_match(void) {
  rtcpet_snap was, now;
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  rtcpet_answer(&rtcpet_b1, &rtcpet_x);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a1);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
  was = rtcpet_look(&rtcpet_b1);
  rtcpet_now += 100;
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  now = rtcpet_look(&rtcpet_b1);
  CHECK(rtcpet_same_but_out(&was, &now));
}

/* T-57, M82 */
static void test_rtcpeer_error_answer_ends_proposal(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
  rtcpet_reply_as(&rtcpet_b1, &rtcpet_a2, rtcpet_b1.pwd, STUN_BINDING_ERROR);
  CHECK(rtcpet_no_pending(&rtcpet_b1));
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1) && rtcpet_a.gones == 0);
}

/* T-58, M86, M88 */
static void test_rtcpeer_expired_slot_ends_probe(void) {
  for (int answer = 0; answer < 2; answer++) {
    rtcpet_up(rtcpet_all);
    rtcpet_now = 129980;
    rtcpet_propose(&rtcpet_b1, &rtcpet_a2);
    rtcpet_now = 130040; /* the next request is due at 130030 */
    if (answer) {
      rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
    } else {
      wired_rtc_tick(&rtcpet_r, rtcpet_now);
    }
    CHECK(rtcpet_out_n == 0 && rtcpet_a.gones == 1 && rtcpet_used() == 0);
  }
}

/* T-59, M61, M79: with the right credentials, from the address of someone
 * else, over and over. */
static void test_rtcpeer_spoofing_client_cannot_aim_media(void) {
  usz got = 0, sent = 0;
  rtcpet_up(rtcpet_all);
  rtcpet_b1.at = rtcpet_x;
  for (int i = 0; i < 1000; i++) {
    rtcpet_now += 10;
    if (i % 5 == 0) {
      rtcpet_nominate(&rtcpet_b1, &rtcpet_x);
      rtcpet_say(&rtcpet_b1, &rtcpet_x, "x");
      dtlst_put_rec(23, dtlst_c.tx, rtcpet_cs("x"));
      got += rtcpet_req_n;
    }
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    CHECK(rtcpet_sends(&rtcpet_b1, "x"));
    sent += rtcpet_stun_to(&rtcpet_x);
    rtcpet_drop();
  }
  CHECK(sent > 0 && sent <= 3 * got);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
}

/* T-33, M16 */
static void test_rtcpeer_restart_clears_pending(void) {
  rtcpet_up(rtcpet_all);
  rtcpet_b1.at = rtcpet_a2;
  rtcpet_nominate(&rtcpet_b1, &rtcpet_a2);
  rtcpet_pump(&rtcpet_b1);
  rtcpet_restart(&rtcpet_b1);
  CHECK(!rtcpet_look(&rtcpet_b1).has_pend);
  rtcpet_answer(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a1));
  rtcpet_move(&rtcpet_b1, &rtcpet_a2);
  CHECK(rtcpet_selected_is(&rtcpet_b1, &rtcpet_a2));
}

static void test_rtcpeer_path_captured(void) {
  test_rtcpeer_copied_nomination_only_pending();
  test_rtcpeer_victim_answers_wrong();
  test_rtcpeer_replayed_stun_inert();
  test_rtcpeer_replayed_record_inert();
  test_rtcpeer_unnominated_source_dropped();
  test_rtcpeer_spoofing_client_cannot_aim_media();
  test_rtcpeer_address_change_mid_handshake();
  test_rtcpeer_address_swap_before_finished();
  test_rtcpeer_unconfirmed_output_capped();
  test_rtcpeer_unnominated_probe_in_handshake();
  test_rtcpeer_flight_follows_address();
}

static void test_rtcpeer_path_proven(void) {
  test_rtcpeer_path_follows_probe_answer();
  test_rtcpeer_renominated_path_clears_pending();
  test_rtcpeer_confirmed_path_starts_consent();
  test_rtcpeer_expired_probe_not_followed();
  test_rtcpeer_renominated_pending_keeps_probe();
  test_rtcpeer_lost_probe_resent();
  test_rtcpeer_expired_probe_renewed();
  test_rtcpeer_newer_nomination_supersedes_probe();
  test_rtcpeer_answer_source_must_match();
  test_rtcpeer_error_answer_ends_proposal();
  test_rtcpeer_expired_slot_ends_probe();
  test_rtcpeer_restart_clears_pending();
}

static void test_rtcpeer_path_silent(void) {
  test_rtcpeer_silent_path_probes_unnominated();
  test_rtcpeer_silence_counts_selected_only();
  test_rtcpeer_replayed_check_starts_no_probe();
  test_rtcpeer_heard_path_ends_silent_probe();
  test_rtcpeer_unnominated_never_supersedes();
  test_rtcpeer_nomination_upgrades_silent_probe();
  test_rtcpeer_two_paths_do_not_flap();
}

/* ---- keepalives ---- */

/* The one datagram sent is a Binding indication with FINGERPRINT only. */
static int rtcpet_kept_alive(const rtcaddr* to) {
  const rtcpet_dg* d  = &rtcpet_out[0];
  wired_span       dg = wired_span_of(d->b, d->n);
  return rtcpet_out_n == 1 && rtcaddr_eq(&d->to, to) && d->n == 28 &&
         stun_ok(dg) && stun_type(dg) == STUN_BINDING_INDICATION;
}

static void rtcpet_tick_at(u64 ms) {
  rtcpet_now = ms;
  wired_rtc_tick(&rtcpet_r, ms);
}

/* RFC 8445 11, RFC 8839 6: 15 s after the last datagram to the selected
 * address, whatever that was. Other data of an idle channel (a HEARTBEAT
 * after 30 s) comes too late to do it. */
static void test_rtcpeer_keepalive(void) {
  for (u64 check = 0; check <= 10000; check += 10000) {
    u64 t;
    rtcpet_up("d");
    rtcpet_channel(&rtcpet_b1);
    rtcpet_wait(&rtcpet_b1, 500);
    t = rtcpet_now;
    rtcpet_tick_at(t + check);
    rtcpet_nominate(&rtcpet_b1, &rtcpet_a1); /* its answer counts */
    CHECK(rtcpet_to(&rtcpet_a1) == 1);
    rtcpet_drop();
    for (u64 ms = check; ms < check + 15000; ms += 10) {
      rtcpet_tick_at(t + ms);
    }
    CHECK(rtcpet_out_n == 0);
    rtcpet_tick_at(t + check + 15000);
    CHECK(rtcpet_kept_alive(&rtcpet_a1));
  }
}

/* Not before there is a selected address, and not without consent. */
static void test_rtcpeer_keepalive_needs_a_pair(void) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, "d") >= 0);
  rtcpet_tick_at(rtcpet_now + 15000);
  CHECK(rtcpet_out_n == 0);
  rtcpet_up("d");
  rtcpet_tick_at(rtcpet_now + ICELITE_CONSENT_MS);
  CHECK(rtcpet_out_n == 0 && rtcpet_a.gones == 1);
}

void test_rtcpeer_path(void) {
  test_rtcpeer_keepalive();
  test_rtcpeer_keepalive_needs_a_pair();
  test_rtcpeer_path_captured();
  test_rtcpeer_path_proven();
  test_rtcpeer_path_silent();
}
