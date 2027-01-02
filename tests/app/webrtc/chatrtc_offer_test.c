/* POST /rtc in the bridge (rtc/chatrtc_offer.c): against the real hub and
 * gate, the peer layer faked. */
#include "chatrtc_fixture.h"

static u8         rtj_b[RTCSDP_ANSWER_MAX];
static wired_obuf rtj_out = {rtj_b, sizeof rtj_b, 0};

/* Each offer 1 s after the one before: the rate stays out of it. */
static u16 rtj_post(wired_span target, wired_span body) {
  rtx_step(1000);
  return chatrtc_offer(&rtx_c, rtx_now, target, body, &rtj_out);
}

static u16 rtj_join(int id, const char* token) {
  return rtj_post(rtx_target(id), rtx_offer_body(token, 3, 6, 1));
}

static int rtj_said(const char* why) {
  return wired_span_eq_cstr(wired_span_of(rtj_out.p, rtj_out.len), why);
}

static usz rtj_used(void) {
  usz n = 0;
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    n += rtx_c.s[i].used;
  }
  return n;
}

static void test_chatrtc_offer_taken(void) {
  wired_span body = rtx_offer_body("", 3, 6, 1);
  rtx_init(0);
  rtx_peer = 7;
  CHECK(rtj_post(rtx_target(2), body) == 200 && rtj_said("answer"));
  const rtx_ev* e = rtx_nth(&rtx_br, 'a', 7, -1, 0);
  CHECK(e && e->n == body.n - 1); /* without the empty token line */
  CHECK(e && e->b[0] == 'v');
  CHECK(rtj_used() == 1 && rtx_c.s[0].peer == 7 && rtx_c.s[0].me == 1);
  CHECK(rtx_c.s[0].mlines == 9);
}

/* The token line is the SETUP's token, signed for the path a MoQT client
 * would have used. */
static void test_chatrtc_offer_token(void) {
  rtx_init(1);
  CHECK(rtj_join(1, "") == 403 && rtj_said("unauthorized"));
  CHECK(rtj_join(1, "{") == 403 && rtj_said("malformed-auth"));
  CHECK(rtj_used() == 0 && rtx_nth(&rtx_br, 'a', 0, -1, 0) == 0);
  CHECK(rtj_join(1, chrfx_j3a) == 200);
  CHECK(rtj_join(2, chrfx_j3a) == 403 && rtj_said("unauthorized"));
  CHECK(rtj_used() == 1);
}

static const char* const rtj_bad_targets[] = {
    "/rtc",
    "/rtc?",
    "/rtc?room=" CHR_RA "&host=" CHR_K4,
    "/rtc?room=" CHR_RA "&host=" CHR_K4 "&id=user0",
    "/rtc?room=" CHR_RA "&host=" CHR_K4 "&id=user5",
    "/rtc?room=" CHR_RA "&host=" CHR_K4 "&id=user11",
    "/rtc?room=" CHR_RA "&host=" CHR_K4 "&id=User1",
    "/rtc?room=" CHR_RA "&id=user1",
    "/rtc?room=" CHR_RA "x&host=" CHR_K4 "&id=user1",
    "/rtc?room=" CHR_RA "&host=" CHR_K4 "4&id=user1",
    "/rtc?xroom=" CHR_RA "&host=" CHR_K4 "&id=user1",
    "/rtc?room" CHR_RA "&host=" CHR_K4 "&id=user1",
    "/rtc?host=" CHR_K4 "&id=user1&room="};

static void test_chatrtc_offer_bad_query(void) {
  rtx_init(0);
  for (usz i = 0; i < sizeof rtj_bad_targets / sizeof rtj_bad_targets[0]; i++) {
    CHECK(
        rtj_post(
            wired_span_cstr(rtj_bad_targets[i]), rtx_offer_body("", 3, 6, 1)) ==
        400);
    CHECK(rtj_said("bad-query"));
  }
  CHECK(rtj_used() == 0);
  /* any order, and what is not known is skipped */
  CHECK(
      rtj_post(
          wired_span_cstr("/rtc?id=user1&x&host=" CHR_K4 "&room=" CHR_RB),
          rtx_offer_body("", 3, 6, 1)) == 403);
  CHECK(rtj_said("no-such-room"));
}

static u16 rtj_lines(int na, int nv, int data) {
  return rtj_post(rtx_target(1), rtx_offer_body("", na, nv, data));
}

static void test_chatrtc_offer_bad_sdp(void) {
  wired_span ok = rtx_offer_body("", 3, 6, 1);
  rtx_init(0);
  CHECK(rtj_post(rtx_target(1), wired_span_of(0, 0)) == 400);
  CHECK(rtj_said("bad-offer"));
  CHECK(rtj_post(rtx_target(1), wired_span_cstr("\n")) == 400);
  CHECK(rtj_post(rtx_target(1), wired_span_cstr("{}")) == 400);
  CHECK(rtj_post(rtx_target(1), wired_span_of(ok.p + 1, ok.n - 1)) == 400);
  CHECK(rtj_post(rtx_target(1), wired_span_of(ok.p, 60)) == 400);
  CHECK(rtj_lines(4, 5, 1) == 400); /* video comes fourth */
  CHECK(rtj_lines(2, 6, 1) == 400);
  CHECK(rtj_lines(3, 7, 1) == 400);
  CHECK(rtj_used() == 0);
  CHECK(rtx_nth(&rtx_nat, 'c', 0, -1, 0) == 0);
}

/* Trailing sections may be missing. */
static void test_chatrtc_offer_short(void) {
  rtx_init(0);
  CHECK(rtj_lines(1, 0, 0) == 200 && rtx_c.s[0].mlines == 1);
  rtx_init(0);
  CHECK(rtj_lines(3, 1, 1) == 200 && rtx_c.s[0].mlines == 4);
}

/* Refused or not answered: no slot, no seat and no id stays taken. */
static void test_chatrtc_offer_leaves_nothing(void) {
  rtx_init(0);
  rtx_peer = -1;
  for (int i = 0; i < 2 * WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    CHECK(rtj_join(1, "") == 503 && rtj_said("no-slot"));
    CHECK(rtj_join(1, "{") == 403);
  }
  CHECK(rtj_used() == 0);
  rtx_peer = 1;
  CHECK(rtj_join(1, "") == 200);
  CHECK(rtj_join(1, "") == 403 && rtj_said("id-taken"));
  CHECK(rtj_join(2, "") == 200 && rtj_join(3, "") == 200);
  CHECK(rtj_join(4, "") == 403 && rtj_said("room-full"));
  CHECK(rtj_used() == 3 && rtx_reentered == 0);
}

static void test_chatrtc_offer_slots(void) {
  rtx_init(0);
  for (u8 i = 0; i < CHATRTC_PEERS; i++) {
    CHECK(rtx_try(1, chrfx_path_a1, "") != 0);
  }
  CHECK(
      chatrtc_offer(
          &rtx_c, rtx_now, rtx_target(2), rtx_offer_body("", 3, 6, 1),
          &rtj_out) == 503);
  CHECK(rtj_said("no-slot"));
  rtx_step(1); /* the refused ones end */
  CHECK(rtj_join(2, "") == 200);
}

/* Seats of browsers that never come do not keep others out for long: the
 * one that waits the longest goes, from 2 s on and for a good offer only.
 * One that is connected stays. */
static void test_chatrtc_offer_evicts_silent(void) {
  wired_span good;
  rtx_init(0);
  rtx_peer = 7;
  CHECK(rtj_join(1, "") == 200);
  chatrtc_on_up(&rtx_c, 7);
  rtx_step(1);
  /* the other slots: none of them up, each 1 ms later */
  for (u8 i = 1; i < CHATRTC_PEERS; i++) {
    rtx_c.s[i] =
        (chatrtc_sess){.used = 1, .peer = -1, .opened_ms = rtx_now + i};
  }
  good = rtx_offer_body("", 3, 6, 1);
#define RTJ_AT(ms, body) \
  chatrtc_offer(&rtx_c, rtx_now + (ms), rtx_target(2), body, &rtj_out)
  CHECK(RTJ_AT(2000, good) == 503 && rtj_said("no-slot"));
  CHECK(RTJ_AT(2001, wired_span_cstr("x")) == 400 && rtx_c.s[1].me == 0);
  CHECK(rtx_c.s[1].room[0] == 0);
  CHECK(RTJ_AT(2001, good) == 200);
  CHECK(rtx_c.s[0].up && rtx_c.s[1].me == 1 && rtx_c.s[1].peer >= 0);
  CHECK(rtx_c.s[2].used && rtx_c.s[2].peer == -1);
  for (u8 i = 1; i < CHATRTC_PEERS; i++) {
    rtx_c.s[i].up = 1;
  }
  CHECK(RTJ_AT(9000, good) == 503);
#undef RTJ_AT
}

/* 8 at once, 4 per second. */
static void test_chatrtc_offer_rate(void) {
  wired_span none = wired_span_of(0, 0);
  rtx_init(0);
  rtx_step(10000);
  for (int i = 0; i < 8; i++) {
    CHECK(chatrtc_offer(&rtx_c, rtx_now, none, none, &rtj_out) == 400);
  }
  CHECK(chatrtc_offer(&rtx_c, rtx_now, none, none, &rtj_out) == 429);
  CHECK(rtj_said("rate-limited"));
  CHECK(chatrtc_offer(&rtx_c, rtx_now + 249, none, none, &rtj_out) == 429);
  CHECK(chatrtc_offer(&rtx_c, rtx_now + 250, none, none, &rtj_out) == 400);
  CHECK(chatrtc_offer(&rtx_c, rtx_now + 251, none, none, &rtj_out) == 429);
}

/* The run's step has the time its loop round began, the POST its own, a bit
 * later: the session is then new, not as old as the clock. */
static void test_chatrtc_offer_then_older_step(void) {
  rtx_init(0);
  CHECK(rtj_join(1, "") == 200);
  chatrtc_step(&rtx_c, rtx_now - 1);
  CHECK(rtj_used() == 1);
  CHECK(rtx_c.now_ms == rtx_now);
}

void test_chatrtc_offer(void) {
  test_chatrtc_offer_then_older_step();
  test_chatrtc_offer_taken();
  test_chatrtc_offer_token();
  test_chatrtc_offer_bad_query();
  test_chatrtc_offer_bad_sdp();
  test_chatrtc_offer_short();
  test_chatrtc_offer_leaves_nothing();
  test_chatrtc_offer_slots();
  test_chatrtc_offer_evicts_silent();
  test_chatrtc_offer_rate();
}
