/* POST /rtc in the bridge (rtc/chatrtc_offer.c): against the real hub and
 * gate, the peer layer faked. */
#include "chatrtc_fixture.h"

static u8         rtj_b[RTCSDP_ANSWER_MAX];
static wired_obuf rtj_out = {rtj_b, sizeof rtj_b, 0};

/* An offer ms from now, of a client in 192.0.2.0/24. */
static u16 rtj_from(u8 ip, u64 ms, wired_span target, wired_span body) {
  wired_post_req rq = {
      .target = target,
      .body   = body,
      .addr   = {[10] = 0xff, 0xff, 192, 0, 2, ip}};
  return chatrtc_offer(&rtx_c, rtx_now + ms, &rq, &rtj_out);
}

/* Each offer 1 s after the one before and of another client: the limits stay
 * out of it. */
static u16 rtj_post(wired_span target, wired_span body) {
  static u8 ip;
  rtx_step(1000);
  return rtj_from(++ip, 0, target, body);
}

static u16 rtj_join(int id, const char* token) {
  return rtj_post(rtx_target(id), rtx_offer_body(token, 3, 6, 1));
}

static int rtj_said(const char* why) {
  return wired_span_eq_cstr(wired_span_of(rtj_out.p, rtj_out.len), why);
}

/* 200's body: 32 hex digits, a line feed and sdp; rtj_key then has them. */
static char rtj_key[33];
static int  rtj_answered(const char* sdp) {
  wired_span b = wired_span_of(rtj_out.p, rtj_out.len);
  if (b.n < 33 || b.p[32] != '\n') {
    return 0;
  }
  bytes_memcpy(rtj_key, b.p, 32);
  return wired_span_eq_cstr(bytes_sub(b, 33, b.n), sdp);
}

static usz rtj_used(void) {
  usz n = 0;
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    n += rtx_c.s[i].used;
  }
  return n;
}

/* The sections of the nine uses, '-' for none, and the ones received. */
static int rtj_lines_are(const char* m, u16 takes) {
  int ok = rtx_c.s[0].line.takes == takes;
  for (usz k = 0; k < CHATRTC_USES; k++) {
    ok &= rtx_c.s[0].line.m[k] == (m[k] == '-' ? 0xff : m[k] - '0');
  }
  return ok;
}

static void test_chatrtc_offer_taken(void) {
  wired_span body = rtx_offer_body("", 3, 6, 1);
  rtx_init(0);
  rtx_peer = 7;
  CHECK(rtj_post(rtx_target(2), body) == 200 && rtj_answered("answer"));
  const rtx_ev* e = rtx_nth(&rtx_br, 'a', 7, -1, 0);
  CHECK(e && e->n == body.n - 1); /* without the empty token line */
  CHECK(e && e->b[0] == 'v');
  CHECK(rtj_used() == 1 && rtx_c.s[0].peer == 7 && rtx_c.s[0].me == 1);
  CHECK(rtj_lines_are("012345678", 0x1ff));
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
  CHECK(rtj_lines(4, 5, 1) == 400); /* nobody's fourth audio section */
  CHECK(rtj_lines(3, 7, 1) == 400);
  CHECK(rtj_used() == 0);
  CHECK(rtx_nth(&rtx_nat, 'c', 0, -1, 0) == 0);
}

/* Each section gets its use by its place among those of its kind, wherever
 * the others are. */
static void rtj_layout(const char* kinds, const char* m, u16 takes) {
  rtx_init(0);
  CHECK(rtj_post(rtx_target(1), rtx_offer_of("", kinds)) == 200);
  CHECK(rtj_lines_are(m, takes));
}

static void test_chatrtc_offer_layouts(void) {
  rtj_layout("A", "0--------", 1);
  rtj_layout("AaaVD", "0123-----", 0xf);
  rtj_layout("D", "---------", 0);
  rtj_layout("DVvAa", "34-12----", 0x1b);
  rtj_layout("AaVvvVvv", "01-234567", 0x1fb);
  /* only what the browser receives on is sent */
  rtj_layout("sxaVywv", "0123456--", 0x4c);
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
  rtx_peer = 2;
  CHECK(rtj_join(1, "") == 403 && rtj_said("id-taken"));
  CHECK(rtx_count(&rtx_br, 'c', 2, -1) == 1); /* nor its peer */
  CHECK(rtj_join(2, "") == 200);
  rtx_peer = 3;
  CHECK(rtj_join(3, "") == 200);
  rtx_peer = 4;
  CHECK(rtj_join(4, "") == 403 && rtj_said("room-full"));
  CHECK(rtj_used() == 3 && rtx_reentered == 0);
}

static void test_chatrtc_offer_slots(void) {
  rtx_init(0);
  for (u8 i = 0; i < CHATRTC_PEERS; i++) {
    CHECK(rtx_try(1, chrfx_path_a1, "") != 0);
  }
  CHECK(rtj_from(1, 0, rtx_target(2), rtx_offer_body("", 3, 6, 1)) == 503);
  CHECK(rtj_said("no-slot"));
  rtx_step(1); /* the refused ones end */
  CHECK(rtj_join(2, "") == 200);
}

/* The one session of user<id> with a browser's peer, or 0. */
static const chatrtc_sess* rtj_of(u8 id) {
  const chatrtc_sess* s = 0;
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    const chatrtc_sess* t = &rtx_c.s[i];
    if (t->used && t->me == id - 1 && t->peer >= 0) {
      CHECK(!s);
      s = t;
    }
  }
  return s;
}

/* The peer made for a refused offer went, and no other. */
static int rtj_closed_only(usz peer) {
  return rtx_count(&rtx_br, 'c', peer, -1) == 1 &&
         rtx_br.n == rtx_count(&rtx_br, 'a', peer, -1) + 1;
}

/* user1 connected, and every other slot waiting for a browser of nobody's
 * room, each 1 ms longer than the next. */
static void rtj_full(void) {
  rtx_init(0);
  rtx_peer = 7;
  CHECK(rtj_join(1, "") == 200);
  chatrtc_on_up(&rtx_c, 7);
  rtx_step(1);
  for (u8 i = 1; i < CHATRTC_PEERS; i++) {
    rtx_c.s[i] =
        (chatrtc_sess){.used = 1, .peer = -1, .opened_ms = rtx_now + i};
  }
}

/* Seats of browsers that never come do not keep others out for long: the
 * one that waits the longest goes, from 2 s on and for a good offer only.
 * One that is connected stays. */
static void test_chatrtc_offer_evicts_silent(void) {
  wired_span good;
  rtj_full();
  good = rtx_offer_body("", 3, 6, 1);
#define RTJ_AT(ms, body) rtj_from(1, ms, rtx_target(2), body)
  CHECK(RTJ_AT(2000, good) == 503 && rtj_said("no-slot"));
  CHECK(RTJ_AT(2001, wired_span_cstr("x")) == 400 && rtx_c.s[1].used);
  CHECK(RTJ_AT(2001, good) == 200);
  CHECK(rtx_c.s[0].up && !rtx_c.s[1].used && rtj_of(2));
  CHECK(rtx_c.s[2].used && rtx_c.s[2].peer == -1);
  CHECK(rtj_used() == CHATRTC_PEERS);
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    rtx_c.s[i].up = 1;
  }
  CHECK(RTJ_AT(9000, good) == 503);
#undef RTJ_AT
}

/* What the gate refuses takes nobody's place: no such room, no good token,
 * an id that is taken. */
static void test_chatrtc_offer_refused_evicts_nobody(void) {
  wired_span other =
      wired_span_cstr("/rtc?room=" CHR_RB "&host=" CHR_K4 "&id=user2");
  rtj_full();
  rtx_br.n = 0;
  CHECK(rtj_from(1, 5000, other, rtx_offer_body("", 3, 6, 1)) == 403);
  CHECK(rtj_said("no-such-room"));
  CHECK(
      rtj_from(2, 5000, rtx_target(2), rtx_offer_body("{", 3, 6, 1)) == 403 &&
      rtj_said("malformed-auth"));
  CHECK(rtx_br.n == 0); /* nor is a peer made for it */
  rtx_peer = 8;
  CHECK(
      rtj_from(3, 5000, rtx_target(1), rtx_offer_body("", 3, 6, 1)) == 403 &&
      rtj_said("id-taken"));
  CHECK(rtj_used() == CHATRTC_PEERS && rtj_closed_only(8));
  for (u8 i = 0; i < CHATRTC_PEERS; i++) {
    CHECK(rtx_c.s[i].used && !rtx_c.s[i].shut);
  }
  CHECK(
      rtj_from(4, 5000, rtx_target(2), rtx_offer_body("", 3, 6, 1)) == 200 &&
      rtj_used() == CHATRTC_PEERS);
}

/* One address has half the slots at most for browsers that are not there: an
 * offer beyond that replaces its own oldest, never another's, and only when
 * the gate takes it. */
static void test_chatrtc_offer_waiting_per_address(void) {
  wired_span b;
  u64        was;
  rtx_init(0);
  rtx_step(10000);
  b = rtx_offer_body("", 3, 6, 1);
  CHECK(rtj_from(1, 0, rtx_target(1), b) == 200);
  CHECK(rtj_from(1, 1, rtx_target(2), b) == 200);
  CHECK(rtj_from(1, 2, rtx_target(3), b) == 503 && rtj_said("no-slot"));
  CHECK(rtj_from(2, 2, rtx_target(3), b) == 200 && rtj_used() == 3);
  CHECK(rtj_from(1, 1999, rtx_target(4), b) == 503);
  CHECK(rtj_from(1, 2000, rtx_target(4), rtx_offer_body("{", 3, 6, 1)) == 403);
  CHECK(rtj_of(1) && rtj_used() == 3);
  b = rtx_offer_body("", 3, 6, 1);
  /* the room is full, but for the seat of the one that goes */
  CHECK(rtj_from(1, 2000, rtx_target(4), b) == 200 && rtj_used() == 3);
  CHECK(!rtj_of(1) && rtj_of(2) && rtj_of(3) && rtj_of(4));
  was = rtj_of(2)->opened_ms;
  /* and so with its id: the same browser, loaded again */
  CHECK(rtj_from(1, 3000, rtx_target(2), b) == 200 && rtj_used() == 3);
  CHECK(rtj_of(2) && rtj_of(2)->opened_ms > was && rtj_of(4));
}

static void rtj_seat(int id, int peer) {
  rtx_peer = peer;
  CHECK(rtj_join(id, "") == 200 && rtj_answered("answer"));
  chatrtc_on_up(&rtx_c, (usz)peer);
  rtx_step(1);
}

/* user1 waits in room A with a seat there, the other slots elsewhere. */
static void rtj_full_waiting(void) {
  rtx_init(0);
  rtx_peer = 7;
  CHECK(rtj_join(1, "") == 200);
  for (u8 i = 1; i < CHATRTC_PEERS; i++) {
    rtx_c.s[i] =
        (chatrtc_sess){.used = 1, .peer = -1, .opened_ms = rtx_now + 9};
  }
}

/* A signed offer for the id of the one that goes: taken at once, its token
 * spent once. The same token again is refused and nobody goes for it. */
static void test_chatrtc_offer_takes_id_with_token(void) {
  wired_span b;
  rtj_full_waiting();
  b        = rtx_offer_body(chrfx_j3a, 3, 6, 1);
  rtx_peer = 8;
  CHECK(rtj_from(9, 2000, rtx_target(1), b) == 200);
  CHECK(rtj_of(1) && rtj_of(1)->peer == 8 && rtj_used() == CHATRTC_PEERS);
  CHECK(rtx_count(&rtx_br, 'c', 7, -1) == 1);
  CHECK(rtx_v.gate.rooms.room[0].n == 2); /* the host's and this one's */
  CHECK(rtx_v.gate.rooms.refused[CHATROOM_R_ID_TAKEN] == 0);
  rtx_br.n = 0;
  CHECK(rtj_from(10, 5000, rtx_target(2), b) == 403);
  CHECK(rtj_said("unauthorized") && rtj_of(1) && rtx_br.n == 0);
  CHECK(rtj_used() == CHATRTC_PEERS);
}

/* The id's tracks are the newcomer's from then on: the room hears it. */
static void test_chatrtc_offer_taken_id_is_heard(void) {
  rtx_init(0);
  rtj_seat(3, 9);
  rtj_seat(2, 6);
  rtx_peer = 7;
  CHECK(rtj_join(1, "") == 200);
  rtx_c.s[3] = (chatrtc_sess){.used = 1, .peer = -1, .opened_ms = rtx_now + 9};
  rtx_peer   = 8;
  CHECK(
      rtj_from(99, 2000, rtx_target(1), rtx_offer_body("", 3, 6, 1)) == 200 &&
      rtj_of(1)->peer == 8);
  chatrtc_on_up(&rtx_c, 8);
  rtx_steps(3, 1000);
  rtx_br.n = 0;
  rtx_voice(8, 77, 1, 0, RTX_SPAN(rtx_opus));
  CHECK(rtx_count(&rtx_br, 'r', 9, -1) == 1);
  CHECK(rtx_count(&rtx_br, 'r', 6, -1) == 1);
}

/* The room is full but for the seat of the one that goes, and the id is
 * another's: refused, and everybody keeps seat and id. */
static void test_chatrtc_offer_id_of_another(void) {
  wired_span      b = rtx_offer_body("", 3, 6, 1);
  const chatroom* r = &rtx_v.gate.rooms.room[0];
  u64             since;
  rtx_init(0);
  rtx_step(10000);
  CHECK(rtj_from(1, 0, rtx_target(1), b) == 200);
  CHECK(rtj_from(1, 1, rtx_target(2), b) == 200);
  CHECK(rtj_from(2, 2, rtx_target(3), b) == 200);
  rtx_step(1000);
  since    = r->since_ms;
  rtx_br.n = 0;
  rtx_peer = 8;
  CHECK(rtj_from(1, 2000, rtx_target(3), b) == 403 && rtj_said("id-taken"));
  CHECK(rtj_of(1) && rtj_of(2) && rtj_of(3) && rtj_used() == 3);
  CHECK(rtj_closed_only(8) && r->n == 4 && r->dup == 0 && r->since_ms == since);
  /* user1's claim came back with its seat */
  CHECK(rtj_from(3, 2000, rtx_target(1), b) == 403 && rtj_said("room-full"));
  CHECK(
      chatroom_member_of(
          &rtx_v.gate.rooms, chatrtc_wt((chatrtc_sess*)rtj_of(1)), 0)
          ->claim == 1);
}

/* Nor the tracks: whoever stays is heard as before. */
static void test_chatrtc_offer_unanswered_keeps_tracks(void) {
  rtx_init(0);
  rtj_seat(3, 9);
  rtx_peer = 7;
  CHECK(rtj_join(1, "") == 200);
  for (u8 i = 2; i < 4; i++) {
    rtx_c.s[i] =
        (chatrtc_sess){.used = 1, .peer = -1, .opened_ms = rtx_now + 9};
  }
  rtx_peer = -1;
  CHECK(rtj_from(99, 2000, rtx_target(1), rtx_offer_body("", 3, 6, 1)) == 503);
  chatrtc_on_up(&rtx_c, 7);
  rtx_steps(3, 1000);
  rtx_br.n = 0;
  rtx_voice(7, 77, 1, 0, RTX_SPAN(rtx_opus));
  CHECK(rtx_count(&rtx_br, 'r', 9, -1) == 1);
}

/* An offer the peers take nothing of costs nobody the place either. */
static void test_chatrtc_offer_unanswered_evicts_nobody(void) {
  wired_span b;
  rtj_full_waiting();
  b        = rtx_offer_body("", 3, 6, 1);
  rtx_peer = -1;
  CHECK(rtj_from(9, 2000, rtx_target(1), b) == 503 && rtj_said("no-slot"));
  CHECK(rtj_of(1) && rtj_of(1)->peer == 7 && rtj_used() == CHATRTC_PEERS);
  CHECK(rtx_count(&rtx_br, 'c', 7, -1) == 0);
  CHECK(rtx_v.gate.rooms.room[0].n == 2);
}

/* 8 at once, 4 per second. */
static void test_chatrtc_offer_rate(void) {
  wired_span none = wired_span_of(0, 0);
  rtx_init(0);
  rtx_step(10000);
  for (u8 i = 0; i < 8; i++) {
    CHECK(rtj_from(i, 0, none, none) == 400);
  }
  CHECK(rtj_from(8, 0, none, none) == 429 && rtj_said("rate-limited"));
  CHECK(rtj_from(9, 249, none, none) == 429);
  CHECK(rtj_from(10, 250, none, none) == 400);
  CHECK(rtj_from(11, 251, none, none) == 429);
}

/* One address: 4 at once, 2 per second. What it is refused costs the others
 * nothing. */
static void test_chatrtc_offer_rate_per_address(void) {
  wired_span none = wired_span_of(0, 0);
  rtx_init(0);
  rtx_step(10000);
  for (int i = 0; i < 4; i++) {
    CHECK(rtj_from(1, 0, none, none) == 400);
  }
  for (int i = 0; i < 20; i++) {
    CHECK(rtj_from(1, 0, none, none) == 429);
  }
  for (int i = 0; i < 4; i++) {
    CHECK(rtj_from(2, 0, none, none) == 400);
  }
  CHECK(rtj_from(1, 499, none, none) == 429);
  CHECK(rtj_from(1, 500, none, none) == 400);
  CHECK(rtj_from(1, 501, none, none) == 429);
}

static void test_chatrtc_from_key(void) {
  static const u8 a[16] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 1, [15] = 1};
  static const u8 b[16] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 1, 9, [15] = 2};
  static const u8 c[16] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 2, [15] = 1};
  static const u8 d[16] = {[10] = 0xff, 0xff, 192, 0, 2, 1};
  static const u8 e[16] = {[10] = 0xff, 0xff, 192, 0, 2, 2};
  CHECK(chatrtc_from_key(a) == chatrtc_from_key(b)); /* one /64 */
  CHECK(chatrtc_from_key(a) != chatrtc_from_key(c));
  CHECK(chatrtc_from_key(d) != chatrtc_from_key(e));
}

/* More addresses than are counted: the one not seen for the longest is
 * forgotten, the others are not. */
static void test_chatrtc_offer_many_addresses(void) {
  rtx_init(0);
  rtx_step(10000);
  for (u32 i = 0; i < CHATRTC_FROMS; i++) {
    rtx_c.offers.milli = 8000; /* not the limit here */
    for (int k = 0; k < 4; k++) {
      CHECK(chatrtc_rate_take(&rtx_c, rtx_now + i, 100 + i));
    }
  }
  rtx_c.offers.milli = 8000;
  CHECK(!chatrtc_rate_take(&rtx_c, rtx_now + CHATRTC_FROMS, 101));
  CHECK(chatrtc_rate_take(&rtx_c, rtx_now + CHATRTC_FROMS, 1));   /* for 100 */
  CHECK(chatrtc_rate_take(&rtx_c, rtx_now + CHATRTC_FROMS, 100)); /* for 102 */
  CHECK(!chatrtc_rate_take(&rtx_c, rtx_now + CHATRTC_FROMS, 101));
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

/* --- later offers (rtc/chatrtc_again.c) --- */

/* user<id>'s join as peer, its value in rtj_key. */
static u16 rtj_again(const char* key, const char* kinds) {
  return rtj_post(wired_span_cstr("/rtc?again=1"), rtx_offer_of(key, kinds));
}

/* The session's own browser gets a new answer and keeps its seat. */
static void test_chatrtc_again_taken(void) {
  char key[33];
  rtx_init(0);
  rtj_seat(1, 5);
  bytes_memcpy(key, rtj_key, sizeof key);
  CHECK(rtj_again(key, "AaaVvvVvvD") == 200);
  CHECK(rtj_answered("again") && wired_cstr_eq(rtj_key, key));
  const rtx_ev* e = rtx_nth(&rtx_br, 'b', 5, -1, 0);
  CHECK(e && e->b[0] == 'v');
  CHECK(rtj_used() == 1 && rtx_c.s[0].up && rtx_c.s[0].peer == 5);
  CHECK(rtx_count(&rtx_br, 'a', 5, -1) == 1);
  CHECK(rtx_count(&rtx_br, 'c', 5, -1) == 0);
}

/* Without the session's value nobody gets at a peer: each browser's value is
 * its own, and one that is over has none. */
static void test_chatrtc_again_only_ones_own(void) {
  static const char* const bad[] = {
      "", "0", "00000000000000000000000000000000",
      "0123456789abcdef0123456789abcdeg"};
  char a[34];
  rtx_init(0);
  rtj_seat(1, 5);
  bytes_memcpy(a, rtj_key, 33);
  rtj_seat(2, 6);
  CHECK(!wired_cstr_eq(a, rtj_key));
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(rtj_again(bad[i], "Aaa") == 404 && rtj_said("no-session"));
  }
  CHECK(
      rtj_post(wired_span_cstr("/rtc?again=1"), wired_span_cstr("no line")) ==
      404);
  a[0] ^= 1; /* still a hex digit, or none */
  CHECK(rtj_again(a, "Aaa") == 404);
  a[0] ^= 1;
  a[32] = '0';
  a[33] = 0;
  CHECK(rtj_again(a, "Aaa") == 404);
  a[32] = 0;
  CHECK(rtx_count(&rtx_br, 'b', 5, -1) + rtx_count(&rtx_br, 'b', 6, -1) == 0);
  CHECK(rtj_again(a, "Aaa") == 200 && rtx_count(&rtx_br, 'b', 5, -1) == 1);
  chatrtc_on_gone(&rtx_c, 5);
  CHECK(rtj_again(a, "Aaa") == 404);
  rtx_step(1);
  CHECK(rtj_again(a, "Aaa") == 404);
}

/* A refused offer leaves everything as it was, the sections too. */
static void test_chatrtc_again_refused(void) {
  rtx_init(0);
  rtj_seat(1, 5);
  CHECK(rtj_again(rtj_key, "Aaaa") == 400 && rtj_said("bad-offer"));
  CHECK(rtx_count(&rtx_br, 'b', 5, -1) == 0);
  rtx_reoffer_ok = 0;
  CHECK(rtj_again(rtj_key, "A") == 400 && rtj_said("bad-offer"));
  CHECK(rtj_lines_are("012345678", 0x1ff));
  CHECK(rtj_used() == 1 && rtx_count(&rtx_br, 'c', 5, -1) == 0);
}

/* A later offer counts like any other for its address. */
static void test_chatrtc_again_rate(void) {
  wired_span t = wired_span_cstr("/rtc?again=1");
  rtx_init(0);
  rtj_seat(1, 5);
  rtx_step(10000);
  for (int i = 0; i < 4; i++) {
    CHECK(rtj_from(77, 0, t, rtx_offer_of(rtj_key, "A")) == 200);
  }
  CHECK(rtj_from(77, 0, t, rtx_offer_of(rtj_key, "A")) == 429);
}

/* No value, no session: the seat is given back. */
static void test_chatrtc_offer_no_random(void) {
  rtx_init(0);
  rng_test_fail_after(0);
  CHECK(rtj_join(1, "") == 503 && rtj_said("no-slot"));
  rng_test_fail_after(-1);
  CHECK(rtj_used() == 0);
}

void test_chatrtc_offer(void) {
  test_chatrtc_again_taken();
  test_chatrtc_again_only_ones_own();
  test_chatrtc_again_refused();
  test_chatrtc_again_rate();
  test_chatrtc_offer_no_random();
  test_chatrtc_offer_then_older_step();
  test_chatrtc_offer_taken();
  test_chatrtc_offer_token();
  test_chatrtc_offer_bad_query();
  test_chatrtc_offer_bad_sdp();
  test_chatrtc_offer_layouts();
  test_chatrtc_offer_leaves_nothing();
  test_chatrtc_offer_slots();
  test_chatrtc_offer_evicts_silent();
  test_chatrtc_offer_refused_evicts_nobody();
  test_chatrtc_offer_waiting_per_address();
  test_chatrtc_offer_takes_id_with_token();
  test_chatrtc_offer_taken_id_is_heard();
  test_chatrtc_offer_id_of_another();
  test_chatrtc_offer_unanswered_evicts_nobody();
  test_chatrtc_offer_unanswered_keeps_tracks();
  test_chatrtc_offer_rate();
  test_chatrtc_offer_rate_per_address();
  test_chatrtc_from_key();
  test_chatrtc_offer_many_addresses();
}
