/* The bridge's virtual session: what it asks the hub for, how the gate's
 * answers and the hub's messages end or steer it, who is in the room. */
#include "chatrtc_fixture.h"
#include "test.h"

/* --- bytes, against the frontend's encoders --- */

/* user2 with the vectors' token, against a hub that only records. */
static chatrtc_sess* rtx_stub_join(const char* token) {
  chatrtc_sess* s;
  rtx_init_with(rtx_stub);
  s = rtx_try(2, chrfx_path_a1, token);
  CHECK(s != 0);
  return s;
}

static void rtx_want_ctl(usz i, u64 sid, wired_span want) {
  const rtx_ev* e = rtx_nth(&rtx_up, 's', 0, -1, i);
  CHECK(rtx_is(e, want));
  CHECK(e && e->sid == sid && !e->flag);
}

/* 9.1.4, 9.8: SETUP with the token, then the four PUBLISHes. */
static void test_chatrtc_join_bytes(void) {
  CHECK(!chatrtc_joined(rtx_stub_join("{tok}"))); /* nothing answered yet */
  CHECK(
      rtx_is(rtx_nth(&rtx_up, 'o', 0, -1, 0), wired_span_cstr(chrfx_path_a1)));
  rtx_want_ctl(0, 2, RTX_SPAN(chatrtcv_setup));
  rtx_want_ctl(1, 0, RTX_SPAN(chatrtcv_pub_chat));
  rtx_want_ctl(2, 4, RTX_SPAN(chatrtcv_pub_audio));
  rtx_want_ctl(3, 8, RTX_SPAN(chatrtcv_pub_camera));
  rtx_want_ctl(4, 12, RTX_SPAN(chatrtcv_pub_screen));
  rtx_stub_join("");
  rtx_want_ctl(0, 2, RTX_SPAN(chatrtcv_setup_guest));
}

static int rtx_reply(chatrtc_sess* s, u64 sid, wired_span d) {
  return chatrtc_send(&rtx_c, chatrtc_wt(s), sid, d, 0);
}

static const u8 rtx_ns_user1[] = {0x08, 0x08, 1, 5, 'u', 's', 'e', 'r', '1', 0};
static const u8 rtx_nsdone_user1[] = {0x0e, 0x07, 1,   5,  'u',
                                      's',  'e',  'r', '1'};
static const u8 rtx_ns_cam1[] = {0x08, 0x0f, 2,   5,   'u', 's', 'e', 'r', '1',
                                 6,    'c',  'a', 'm', 'e', 'r', 'a', 0};
/* SUBSCRIBE_OK: alias 18 (user1's camera), no parameters, DYNAMIC_GROUPS 1. */
static const u8 rtx_subok_cam1[] = {0x04, 0x04, 18, 0, 0x30, 1};

/* 9.10, 9.14: announcement and discovery once the browser is connected, and
 * the requests another participant's announcements lead to. */
static void test_chatrtc_room_bytes(void) {
  chatrtc_sess* s = rtx_stub_join("");
  usz           n = rtx_up.n;
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(rtx_up.n == n); /* not connected: not announced */
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_want_ctl(5, 16, RTX_SPAN(chatrtcv_pubns));
  rtx_want_ctl(6, 20, RTX_SPAN(chatrtcv_subns));
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 7); /* not from inside the io op */
  chatrtc_step(&rtx_c, rtx_now);
  rtx_want_ctl(7, 24, RTX_SPAN(chatrtcv_sub_chat));
  rtx_want_ctl(8, 28, RTX_SPAN(chatrtcv_sub_audio));
  /* user1's camera takes Request ID 16, so its update has 18 */
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_cam1));
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 10);
  rtx_reply(s, 32, RTX_SPAN(rtx_subok_cam1));
  chatrtc_step(&rtx_c, rtx_now);
  rtx_want_ctl(10, 32, RTX_SPAN(chatrtcv_update_ngr0));
}

/* 9.5: each REQUEST_UPDATE is answered once, by the step. */
static void test_chatrtc_update_answered(void) {
  chatrtc_sess* s = rtx_stub_join("");
  usz           n = rtx_count(&rtx_up, 's', 0, -1);
  CHECK(rtx_reply(s, 8, RTX_SPAN(chatrtcv_update_ngr0)));
  CHECK(rtx_reply(s, 8, RTX_SPAN(chatrtcv_update_ngr0)));
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == n);
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == n + 2);
  rtx_want_ctl(n, 8, RTX_SPAN(chatrtcv_request_ok));
  rtx_want_ctl(n + 1, 8, RTX_SPAN(chatrtcv_request_ok));
}

/* --- what the hub may not do --- */

/* More unanswered updates than the hub may have in flight: closed, as is
 * anything malformed or cut; nothing of it grows. */
static void test_chatrtc_update_flood_closes(void) {
  chatrtc_sess* s = rtx_stub_join("");
  int           n = 0;
  while (rtx_reply(s, 8, RTX_SPAN(chatrtcv_update_ngr0))) {
    n++;
  }
  CHECK(n == 17 && s->shut);
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(!s->used && rtx_count(&rtx_up, 'c', 0, -1) == 1);
}

static void rtx_bad_ctl(u64 sid, wired_span d) {
  chatrtc_sess* s = rtx_stub_join("");
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(!s->shut);
  rtx_reply(s, sid, d);
  CHECK(s->shut && s->code == 3);
}

static void test_chatrtc_bad_control_closes(void) {
  static const u8 cut_type[] = {0x80};
  static const u8 cut_body[] = {0x04, 0x05, 18, 0};
  static const u8 long_len[] = {0x07, 0xff, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0xff};
  static const u8 bad_ok[]   = {0x04, 0x01, 18};
  static const u8 bad_err[]  = {0x05, 0x01, 0};
  static const u8 bad_ns[]   = {0x08, 0x02, 1, 9};
  static const u8 bad_upd[]  = {0x02, 0x02, 18, 9};
  rtx_bad_ctl(0, RTX_SPAN(cut_type));
  rtx_bad_ctl(24, RTX_SPAN(cut_body));
  rtx_bad_ctl(0, RTX_SPAN(long_len));
  rtx_bad_ctl(24, RTX_SPAN(bad_ok));
  rtx_bad_ctl(0, RTX_SPAN(bad_err));
  rtx_bad_ctl(20, RTX_SPAN(bad_ns));
  rtx_bad_ctl(8, RTX_SPAN(bad_upd));
}

/* Names that are no other participant's are passed over. */
static void test_chatrtc_strange_names_ignored(void) {
  static const u8 own[]   = {0x08, 0x08, 1, 5, 'u', 's', 'e', 'r', '2', 0};
  static const u8 user9[] = {0x08, 0x08, 1, 5, 'u', 's', 'e', 'r', '9', 0};
  static const u8 none[]  = {0x08, 0x02, 0, 0};
  static const u8 three[] = {0x08, 0x0c, 3, 5,   'u', 's', 'e',
                             'r',  '1',  1, 'a', 1,   'b', 0};
  static const u8 sig[]   = {0x08, 0x0f, 2,   5,   'u', 's', 'e', 'r', '1',
                             6,    's',  'i', 'g', 'n', 'a', 'l', 0};
  chatrtc_sess*   s       = rtx_stub_join("");
  usz             n;
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  n = rtx_up.n;
  rtx_reply(s, 20, RTX_SPAN(own));
  rtx_reply(s, 20, RTX_SPAN(user9));
  rtx_reply(s, 20, RTX_SPAN(none));
  rtx_reply(s, 20, RTX_SPAN(three));
  rtx_reply(s, 20, RTX_SPAN(sig));
  rtx_reply(s, 99, RTX_SPAN(rtx_ns_user1)); /* a stream never opened */
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(rtx_up.n == n && rtx_br.n == 0);
}

/* Three refusals, 3 s apart, then none until the track is announced again. */
static void test_chatrtc_refused_sub_retries(void) {
  /* code 0x10 DOES_NOT_EXIST, no retry, no reason */
  static const u8 no[] = {0x05, 0x03, 0x10, 0, 0};
  chatrtc_sess*   s    = rtx_stub_join("");
  chatrtc_sub*    b    = &s->mate[0].sub[CHATRTC_AUDIO];
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  for (int i = 0; i < 3; i++) {
    chatrtc_step(&rtx_c, rtx_now);
    CHECK(b->st == CHATRTC_SUB_SENT);
    rtx_reply(s, b->sid, RTX_SPAN(no));
    chatrtc_step(&rtx_c, rtx_now += 2999);
    CHECK(b->st == CHATRTC_SUB_FREE);
    CHECK(rtx_count(&rtx_up, 'z', 0, -1) == (usz)i + 1); /* stream freed */
    rtx_now++;
  }
  chatrtc_step(&rtx_c, rtx_now += 60000);
  CHECK(b->st == CHATRTC_SUB_FREE && !s->shut);
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(b->st == CHATRTC_SUB_SENT);
}

/* Only refusals in a row count: a track that was accepted in between is
 * subscribed to again each time it ends. */
static void test_chatrtc_accepted_sub_retries(void) {
  static const u8 ok[]   = {0x04, 0x02, 4, 0};
  static const u8 done[] = {0x0b, 0x03, 0, 0, 0};
  chatrtc_sess*   s      = rtx_stub_join("");
  chatrtc_sub*    b      = &s->mate[0].sub[CHATRTC_AUDIO];
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  for (int i = 0; i < 5; i++) {
    chatrtc_step(&rtx_c, rtx_now);
    CHECK(b->st == CHATRTC_SUB_SENT);
    rtx_reply(s, b->sid, RTX_SPAN(ok));
    CHECK(b->st == CHATRTC_SUB_LIVE && !s->shut);
    rtx_reply(s, b->sid, RTX_SPAN(done));
    chatrtc_step(&rtx_c, rtx_now);
    rtx_now += 3000;
  }
}

/* INTERNAL_ERROR on the chat track: no room for the history. At once once
 * more, without it. */
static void test_chatrtc_no_room_for_history(void) {
  static const u8 no[] = {0x05, 0x03, 0x00, 0, 0};
  chatrtc_sess*   s    = rtx_stub_join("");
  chatrtc_sub*    b    = &s->mate[0].sub[CHATRTC_CHAT];
  chatrtc_bind(s, 7, rtx_lines(9));
  chatrtc_on_up(&rtx_c, 7);
  chatrtc_step(&rtx_c, rtx_now);
  rtx_reply(s, 20, RTX_SPAN(rtx_ns_user1));
  chatrtc_step(&rtx_c, rtx_now);
  rtx_reply(s, b->sid, RTX_SPAN(no));
  chatrtc_step(&rtx_c, rtx_now);
  CHECK(b->st == CHATRTC_SUB_SENT && b->nofill);
  /* 48 bytes: SUBSCRIBE of user1 without parameters */
  CHECK(rtx_up.e[rtx_up.n - 1].n == sizeof chatrtcv_sub_audio - 6);
}

/* --- against the real hub and gate --- */

static void test_chatrtc_admitted(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_try(1, chrfx_path_a1, "");
  CHECK(s && chatrtc_joined(s));
  CHECK(chatrtc_owns(&rtx_c, chatrtc_wt(s)));
  CHECK(!chatrtc_owns(&rtx_c, CHR_S(1)));
  CHECK(rtx_v.gate.rooms.room[0].state == CHATROOM_LIVE);
  CHECK(rtx_reentered == 0);
}

/* A refused join holds the gate's reason and leaves nothing behind. */
static void rtx_refused(
    u8 id, const char* path, const char* token, const char* why) {
  chatrtc_sess* s = rtx_try(id, path, token);
  CHECK(s && !chatrtc_joined(s));
  if (!s) {
    return;
  }
  CHECK(wired_span_eq_cstr(wired_span_of(s->reason, s->reason_n), why));
  chatrtc_end(&rtx_c, s);
  CHECK(!s->used);
}

static void test_chatrtc_refusals(void) {
  rtx_init(0);
  rtx_refused(1, chrfx_path_b2, "", "no-such-room");
  rtx_refused(1, chrfx_path_a1, "{", "malformed-auth");
  rtx_refused(1, "/?room=x", "", "no-such-room");
  rtx_join(1, 0);
  rtx_refused(1, chrfx_path_a1, "", "id-taken");
  rtx_join(2, 1);
  rtx_join(3, 2); /* with CHR_S(9) the fourth */
  rtx_refused(4, chrfx_path_a1, "", "room-full");
  CHECK(rtx_reentered == 0);
}

/* "Login required": a guest is refused, a signed token is taken, once. */
static void test_chatrtc_login_required(void) {
  rtx_init(1);
  rtx_refused(1, chrfx_path_a1, "", "unauthorized");
  chatrtc_sess* s = rtx_try(1, chrfx_path_a1, chrfx_j3a);
  CHECK(s && chatrtc_joined(s));
  rtx_refused(2, chrfx_path_a1, chrfx_j3a, "unauthorized");
}

static void test_chatrtc_bad_join(void) {
  chatrtc_join j = {.room = wired_span_cstr("short"), .id = 1};
  rtx_init(0);
  CHECK(chatrtc_open(&rtx_c, rtx_now, &j) == 0);
  CHECK(rtx_try(0, chrfx_path_a1, "") == 0);
  CHECK(rtx_try(5, chrfx_path_a1, "") == 0);
  for (u8 i = 0; i < CHATRTC_SESSIONS; i++) {
    CHECK(rtx_try(1, chrfx_path_a1, "") != 0);
  }
  CHECK(rtx_try(1, chrfx_path_a1, "") == 0); /* no slot */
}

/* A token that fits no SETUP ends the session instead of being cut. */
static void test_chatrtc_token_too_long(void) {
  static char big[CHATRTC_TX_BUF + 1];
  for (usz i = 0; i < sizeof big - 1; i++) {
    big[i] = 'a';
  }
  chatrtc_sess* s = rtx_stub_join(big);
  CHECK(s->shut && !chatrtc_joined(s));
  CHECK(rtx_count(&rtx_up, 's', 0, -1) == 0);
}

/* The room's end closes the browser; its seat and slot are free. */
static void test_chatrtc_room_end(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_join(1, 5);
  chatroom_end(&rtx_v.gate.rooms, &rtx_v.gate.rooms.room[0], CHATROOM_END_HOST);
  CHECK(s->shut);
  CHECK(
      wired_span_eq_cstr(wired_span_of(s->reason, s->reason_n), "room-ended"));
  rtx_step(1);
  CHECK(!s->used && rtx_count(&rtx_br, 'c', 5, -1) == 1);
  CHECK(chatrtc_send(&rtx_c, chatrtc_wt(s), 0, wired_span_of(0, 0), 1) == 0);
  CHECK(chatrtc_uni(&rtx_c, chatrtc_wt(s), wired_span_of(0, 0), 1) == -1);
  CHECK(chatrtc_dgram(&rtx_c, chatrtc_wt(s), wired_span_of(0, 0)) == 0);
  CHECK(chatrtc_shut(&rtx_c, chatrtc_wt(s), 0, wired_span_of(0, 0)) == 0);
  CHECK(rtx_reentered == 0);
}

/* GOAWAY: the page joins anew, by POST. */
static void test_chatrtc_goaway(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_join(1, 5);
  wired_moqt_goaway_session(&rtx_v.hub, CHR_S(9), wired_span_of(0, 0), 1000);
  CHECK(!s->shut);
  wired_moqt_goaway_session(
      &rtx_v.hub, chatrtc_wt(s), wired_span_of(0, 0), 1000);
  CHECK(s->shut);
  rtx_step(1);
  CHECK(!s->used);
}

/* 10 s without a connection, or the connection gone: the seat is free. */
static void test_chatrtc_silent_peer_freed(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_try(1, chrfx_path_a1, "");
  chatrtc_bind(s, 5, rtx_lines(9));
  rtx_step(9999);
  CHECK(s->used);
  rtx_step(1);
  CHECK(!s->used && rtx_count(&rtx_br, 'c', 5, -1) == 1);
  s = rtx_join(1, 6); /* the id is free again */
  rtx_step(60000);
  CHECK(s->used);
  chatrtc_on_gone(&rtx_c, 5); /* an old peer */
  CHECK(!s->shut);
  chatrtc_on_gone(&rtx_c, 6);
  CHECK(s->used && s->shut); /* only noted */
  rtx_step(1);
  CHECK(!s->used);
  rtx_join(1, 6);
  CHECK(rtx_reentered == 0);
}

/* A native user2 joins, is subscribed to, leaves and comes back. */
static void test_chatrtc_participant_comes_and_goes(void) {
  static const u8 joined[] = {1, 2}, left[] = {2, 2};
  rtx_init(0);
  chatrtc_sess* s = rtx_join(1, 5);
  rtx_nat_join();
  CHECK(rtx_br.n == 0);
  rtx_step(1);
  CHECK(rtx_is(rtx_nth(&rtx_br, 'm', 5, 0, 0), RTX_SPAN(joined)));
  CHECK(s->mate[0].sub[CHATRTC_CHAT].st == CHATRTC_SUB_LIVE);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_LIVE);
  CHECK(s->mate[0].sub[CHATRTC_CAMERA].st == CHATRTC_SUB_FREE);
  rtx_nat_leave();
  rtx_step(1);
  CHECK(rtx_is(rtx_nth(&rtx_br, 'm', 5, 0, 1), RTX_SPAN(left)));
  CHECK(s->mate[0].sub[CHATRTC_CHAT].st == CHATRTC_SUB_FREE);
  rtx_nat_join();
  rtx_steps(2, 1);
  CHECK(rtx_is(rtx_nth(&rtx_br, 'm', 5, 0, 2), RTX_SPAN(joined)));
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_LIVE);
  CHECK(!s->shut && rtx_reentered == 0);
}

/* 47 request streams per session at most: no matter how often someone comes
 * and goes, the bridge gives its streams back. */
static void test_chatrtc_requests_not_leaked(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_join(1, 5);
  for (int i = 0; i < 100; i++) {
    rtx_nat_join();
    rtx_step(1);
    rtx_nat_leave();
    rtx_step(1);
  }
  rtx_nat_join();
  rtx_step(1);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_LIVE);
}

/* What the offer has no m-line for is not subscribed to. */
static void test_chatrtc_missing_mlines(void) {
  rtx_init(0);
  chatrtc_sess* s = rtx_try(1, chrfx_path_a1, "");
  chatrtc_bind(s, 5, rtx_lines(0));
  chatrtc_on_up(&rtx_c, 5);
  rtx_nat_join();
  rtx_steps(2, 1);
  CHECK(s->mate[0].sub[CHATRTC_CHAT].st == CHATRTC_SUB_LIVE);
  CHECK(s->mate[0].sub[CHATRTC_AUDIO].st == CHATRTC_SUB_FREE);
}

void test_chatrtc_ctl(void) {
  test_chatrtc_join_bytes();
  test_chatrtc_room_bytes();
  test_chatrtc_update_answered();
  test_chatrtc_update_flood_closes();
  test_chatrtc_bad_control_closes();
  test_chatrtc_strange_names_ignored();
  test_chatrtc_refused_sub_retries();
  test_chatrtc_accepted_sub_retries();
  test_chatrtc_no_room_for_history();
  test_chatrtc_admitted();
  test_chatrtc_refusals();
  test_chatrtc_login_required();
  test_chatrtc_bad_join();
  test_chatrtc_token_too_long();
  test_chatrtc_room_end();
  test_chatrtc_goaway();
  test_chatrtc_silent_peer_freed();
  test_chatrtc_participant_comes_and_goes();
  test_chatrtc_requests_not_leaked();
  test_chatrtc_missing_mlines();
}
