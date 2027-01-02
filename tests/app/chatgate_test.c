/* moqt_chat's gate (examples/moqt_chat/server/gate/): the NIP-98 token at
 * SETUP, pending sessions and their kinds, id claims, the authorize
 * hooks, the tap and the lobby rules. The room domain itself is tested in
 * chatroom_test.c. */
#include "chat_fixture.h"
#include "moqgo_golden.h"

/* ===================== token layer ===================== */

static moqctl_token chr_tok;

/* s connects with path and presents tok (0: none); the close code. */
static u32 chr_admit(wired_wt_session* s, const char* path, const char* tok) {
  wired_span reason = wired_span_of(0, 0);
  u32        code;
  chatpend_opened(&chr_t, s, wired_span_cstr(path), 0);
  chr_tok = (moqctl_token){
      .alias_type = MOQCTL_TOKEN_USE_VALUE,
      .value      = wired_span_cstr(tok ? tok : "")};
  code = chatadmit_session(
      &chr_t, s, &(wired_moqt_admit_req){.token = tok ? &chr_tok : 0}, &reason);
  wired_span_to_cstr(chr_close_why, sizeof chr_close_why, reason);
  return code;
}

/* Live entries of the replay cache. */
static usz chr_replay_n(void) {
  usz n = 0;
  for (usz i = 0; i < NIP98_REPLAY_CAP; i++) {
    n += chr_t.replay.ent[i].used && chr_t.replay.ent[i].expiry >= CHR_T;
  }
  return n;
}

static void test_chatroom_invalid_token_spends_nothing(void) {
  static char bad[sizeof chrfx_c1a];
  usz         sig = sizeof chrfx_c1a - 5; /* a hex digit of "sig" */
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a2, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, "{") == CHATROOM_MALFORMED_AUTH);
  bytes_memcpy(bad, chrfx_c1a, sizeof bad);
  bad[sig] = bad[sig] == '0' ? '1' : '0';
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, bad) == CHATROOM_UNAUTHORIZED);
  chatgate_tick(&chr_t, 2000, CHR_T + 61);
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == CHATROOM_EXPIRED_AUTH);
  CHECK(chr_replay_n() == 0 && chr_state(0) == CHATROOM_FREE);
  chatgate_tick(&chr_t, 3000, CHR_T);
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == 0);
  CHECK(chr_replay_n() == 1 && chr_state(0) == CHATROOM_VERIFYING);
  CHECK(wired_cstr_eq(chr_ask_nip05, "alice@d1.example")); /* lowercased */
}

static void test_chatroom_refused_token_not_spent(void) {
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == 0);
  CHECK(chr_admit(CHR_S(2), chrfx_path_c1, chrfx_c1c) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "no-room-slots"));
  CHECK(chr_replay_n() == 1);
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 0);
  CHECK(chr_admit(CHR_S(3), chrfx_path_c1, chrfx_c1c) == 0);
  CHECK(chr_replay_n() == 2 && chr_t.rooms.room[0].id[0] == 'C');
}

/* A refusal whose code is NO_ERROR (room-ended) cannot be told from an
 * admission by the code alone (wired_moqt_admit_fn: 0 admits), so the
 * admission closes the session itself: a host page that lost the room's
 * close and auto-rejoins must get room-ended, not a hub SETUP (s28). */
static void test_chatroom_admit_ended_closes(void) {
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == 0);
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  chr_t.rooms.lifetime_ms = 10000;
  chatgate_tick(&chr_t, 1000 + 10000, CHR_T);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chr_closes = 0;
  CHECK(chr_admit(CHR_S(2), chrfx_path_a1, chrfx_c1a) == CHATROOM_NO_ERROR);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(2));
  CHECK(chr_close_code == CHATROOM_NO_ERROR);
  CHECK(wired_cstr_eq(chr_close_why, "room-ended"));
}

static void test_chatroom_token_once(void) {
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == 0);
  CHECK(chr_admit(CHR_S(2), chrfx_path_a1, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "unauthorized"));
  CHECK(chr_t.rooms.room[0].n == 1);
}

static void test_chatroom_replay_full_busy(void) {
  u8 id[32] = {0};
  chr_init();
  for (usz i = 0; i < NIP98_REPLAY_CAP; i++) {
    id[0] = (u8)i;
    id[1] = (u8)(i >> 8);
    nip98_replay_admit(&chr_t.replay, id, CHR_T, CHR_T);
  }
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "server-busy"));
  CHECK(chr_state(0) == CHATROOM_FREE && chr_replay_n() == NIP98_REPLAY_CAP);
}

/* The browser signs u = https://hub.example:4433 + the CONNECT :path;
 * a moqt:// --public-url for that origin admits it. */
static void test_chatroom_moqt_public_url_admits(void) {
  static char url[WIRED_MOQURI_CAP];
  chr_init();
  CHECK(chatcfg_public_url_norm(
      wired_span_cstr("moqt://hub.example:4433"), url, sizeof url));
  chr_t.public_url = url;
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a_4433) == 0);
}

static void test_chatroom_host_mismatch(void) {
  chr_live_a();
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk2, 0)) ==
      CHATROOM_R_UNAUTHORIZED);
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a2, chrfx_x1a) == CHATROOM_UNAUTHORIZED);
  CHECK(chr_state(0) == CHATROOM_FREE && chr_replay_n() == 0);
}

static void test_chatroom_id_claims(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user1")));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user1")));
  CHECK(!chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user2")));
  CHECK(!chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user9")));
  CHECK(chr_closes == 0);
  CHECK(!chatauth_claim(&chr_t.rooms, CHR_S(2), wired_span_cstr("user1")));
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(2));
  CHECK(wired_cstr_eq(chr_close_why, "id-taken"));
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(2), 0));
  chatpend_closed(&chr_t, CHR_S(1));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, 0));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(3), wired_span_cstr("user1")));
}

static int chr_pub(wired_wt_session* s, const char* room, const char* name);
static moqctl_ns chr_ns(const char* room, const char* f3, const char* f4);
static int       chr_pubns(wired_wt_session* s, moqctl_ns ns);

static u32 chr_people(void) {
  u32 open = 0, people = 0;
  chatroom_stats(&chr_t.rooms, &open, &people);
  return people;
}

/* p1's room A (auth 0 open, 1 Login-required) live, s1 its creator; room
 * events recorded from here on. */
static void chr_live_mode(int auth) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", auth));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  chr_t.rooms.ports.event = chr_event;
  chr_events              = 0;
}

/* A second session of the holder's key (both keyed, open or auth room) is
 * a transport switch: it takes the id over on its claim, nobody is closed,
 * the old member is retired (never claims again) and stays seated, not
 * counted, until it closes -- then it leaves with no leave event. */
static void chr_handover(int auth) {
  chr_live_mode(auth);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  CHECK(
      chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2)) ==
      CHATROOM_R_NONE);
  CHECK(chr_people() == 2);
  chr_closes = 0;
  CHECK(chr_pub(CHR_S(3), CHR_RA, "user2"));
  CHECK(chr_pub(CHR_S(3), CHR_RA, "user2/audio"));
  CHECK(chr_closes == 0 && chr_people() == 2);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0)->claim == 2);
  CHECK(!chr_pub(CHR_S(2), CHR_RA, "user2"));
  CHECK(!chr_pub(CHR_S(2), CHR_RA, "user3"));
  CHECK(chr_closes == 0 && chatroom_member_of(&chr_t.rooms, CHR_S(2), 0));
  CHECK(chr_pubns(CHR_S(3), chr_ns(CHR_RA, "user2", 0)));
  chatpend_closed(&chr_t, CHR_S(2));
  CHECK(chr_events == 0 && chr_people() == 2);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0)->claim == 2);
  chatpend_closed(&chr_t, CHR_S(3));
  CHECK(chr_events == 1 && wired_cstr_eq(chr_ev_what, "leave"));
  chr_t.rooms.ports.event = 0;
}

/* The overlap may take only its pair's id (one key, one participant):
 * another id closes it id-taken, silently, freeing the overlap seat. */
static void chr_handover_wrong_id(int auth) {
  chr_live_mode(auth);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_t.rooms.room[0].dup == 1);
  chr_closes = 0;
  CHECK(!chr_pub(CHR_S(3), CHR_RA, "user3"));
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(3));
  CHECK(wired_cstr_eq(chr_close_why, "id-taken"));
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(3), 0));
  CHECK(chr_t.rooms.room[0].dup == 0 && chr_people() == 2);
  CHECK(chr_events == 0);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(2), 0)->claim == 2);
  chr_t.rooms.ports.event = 0;
}

/* The new session closes first after taking the id: the retired old one
 * is closed "replaced" (its client reconnects) and the participant leaves. */
static void chr_handover_new_closes(int auth) {
  chr_live_mode(auth);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(3), CHR_RA, "user2"));
  chr_closes = 0;
  chatpend_closed(&chr_t, CHR_S(3));
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(2));
  CHECK(wired_cstr_eq(chr_close_why, "replaced"));
  CHECK(chr_close_code == CHATROOM_NO_ERROR);
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(2), 0));
  CHECK(chr_events == 1 && wired_cstr_eq(chr_ev_what, "leave"));
  CHECK(chr_people() == 1 && chr_t.rooms.room[0].dup == 0);
  chr_t.rooms.ports.event = 0;
}

/* Another key, or a keyless guest, asking a held id is still id-taken. */
static void chr_handover_strangers(int auth) {
  chr_live_mode(auth);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk3));
  CHECK(!chr_pub(CHR_S(3), CHR_RA, "user2"));
  CHECK(wired_cstr_eq(chr_close_why, "id-taken") && chr_close_s == CHR_S(3));
  if (!auth) { /* a keyless guest enters an open room only */
    chr_enter(CHR_S(4), chr_join(CHR_RA, chrfx_pk1, 0));
    CHECK(!chr_pub(CHR_S(4), CHR_RA, "user2"));
    CHECK(wired_cstr_eq(chr_close_why, "id-taken") && chr_close_s == CHR_S(4));
  }
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(2), 0)->claim == 2);
  chr_t.rooms.ports.event = 0;
}

static void test_chatroom_id_handover(void) {
  for (int auth = 0; auth < 2; auth++) {
    chr_handover(auth);
    chr_handover_new_closes(auth);
    chr_handover_wrong_id(auth);
    chr_handover_strangers(auth);
  }
}

#define CHR_K5 \
  "5555555555555555555555555555555555555555555555555555555555555555"

/* A full room (4) seats a member key's second session in its one overlap
 * seat: still 4 people, nobody closed, another key still room-full. A
 * third session of that key is refused while the switch is in progress
 * (nobody retired); once the id moved, it replaces the retired one (a
 * crash and quick reloads). Closing the old one frees the overlap. */
static void chr_full_handover(int auth) {
  chr_live_mode(auth);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk3));
  chr_enter(CHR_S(4), chr_join(CHR_RA, chrfx_pk1, CHR_K4));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  CHECK(chr_people() == 4);
  chr_closes = 0;
  CHECK(
      chr_enter(CHR_S(5), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2)) ==
      CHATROOM_R_NONE);
  CHECK(chr_closes == 0 && chr_people() == 4);
  CHECK(
      chr_enter(CHR_S(6), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2)) ==
      CHATROOM_R_ROOM_FULL);
  CHECK(
      chr_enter(CHR_S(7), chr_join(CHR_RA, chrfx_pk1, CHR_K5)) ==
      CHATROOM_R_ROOM_FULL);
  CHECK(chr_pub(CHR_S(5), CHR_RA, "user2"));
  CHECK(
      chr_enter(CHR_S(6), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2)) ==
      CHATROOM_R_NONE);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(2));
  CHECK(wired_cstr_eq(chr_close_why, "replaced"));
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(2), 0));
  CHECK(chr_events == 0 && chr_people() == 4);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(5), 0)->claim == 2);
  CHECK(chr_pub(CHR_S(6), CHR_RA, "user2"));
  chatpend_closed(&chr_t, CHR_S(5));
  CHECK(chr_events == 0 && chr_people() == 4);
  CHECK(
      chr_enter(CHR_S(7), chr_join(CHR_RA, chrfx_pk1, CHR_K5)) ==
      CHATROOM_R_ROOM_FULL);
  chr_t.rooms.ports.event = 0;
}

static void test_chatroom_full_handover(void) {
  chr_full_handover(0);
  chr_full_handover(1);
}

/* wired/moqt_chat/<room>[/f3[/f4]] */
static moqctl_ns chr_ns(const char* room, const char* f3, const char* f4) {
  moqctl_ns ns = {0};
  ns.fields[0] = wired_span_cstr("wired");
  ns.fields[1] = wired_span_cstr("moqt_chat");
  ns.fields[2] = wired_span_cstr(room);
  ns.fields[3] = wired_span_cstr(f3 ? f3 : "");
  ns.fields[4] = wired_span_cstr(f4 ? f4 : "");
  ns.n         = 3 + (f3 != 0) + (f4 != 0);
  return ns;
}

static int chr_pubns(wired_wt_session* s, moqctl_ns ns) {
  return chatauth_authorize_ns(&chr_t, s, MOQNS_T_PUBLISH_NAMESPACE, &ns, 0);
}

static int chr_subns(wired_wt_session* s, moqctl_ns ns) {
  return chatauth_authorize_ns(&chr_t, s, MOQNS_T_SUBSCRIBE_NAMESPACE, &ns, 0);
}

static int chr_pub(wired_wt_session* s, const char* room, const char* name) {
  moqctl_ftn f = {.ns = chr_ns(room, 0, 0), .name = wired_span_cstr(name)};
  return chatauth_authorize_pub(&chr_t, s, &f, 0);
}

static int chr_sub(wired_wt_session* s, const char* room, const char* name) {
  moqctl_ftn f = {.ns = chr_ns(room, 0, 0), .name = wired_span_cstr(name)};
  return chatauth_authorize_sub(&chr_t, s, &f, 0);
}

static void test_chatroom_ns_confinement(void) {
  moqctl_ns two = chr_ns(CHR_RA, 0, 0);
  two.n         = 2;
  chr_live_a();
  CHECK(chr_pub(CHR_S(1), CHR_RA, "user1")); /* claims user1 */
  CHECK(chr_pub(CHR_S(1), CHR_RA, "user1/audio"));
  CHECK(!chr_pub(CHR_S(1), CHR_RA, "user2"));
  CHECK(!chr_pub(CHR_S(1), CHR_RA, "user1x"));
  CHECK(!chr_pub(CHR_S(1), CHR_RB, "user1"));
  CHECK(chr_pubns(CHR_S(1), chr_ns(CHR_RA, "user1", 0)));
  CHECK(chr_pubns(CHR_S(1), chr_ns(CHR_RA, "user1", "hi")));
  CHECK(!chr_pubns(CHR_S(1), chr_ns(CHR_RA, "user2", 0)));
  CHECK(!chr_pubns(CHR_S(1), chr_ns(CHR_RA, 0, 0)));
  CHECK(!chr_pubns(CHR_S(1), chr_ns(CHR_RB, "user1", 0)));
  CHECK(chr_subns(CHR_S(1), chr_ns(CHR_RA, 0, 0)));
  CHECK(!chr_subns(CHR_S(1), chr_ns(CHR_RB, 0, 0)));
  CHECK(!chr_subns(CHR_S(1), two));
  CHECK(chr_sub(CHR_S(1), CHR_RA, "user2/audio"));
  CHECK(!chr_sub(CHR_S(1), CHR_RB, "user2"));
  chatpend_closed(&chr_t, CHR_S(1));
  CHECK(!chr_sub(CHR_S(1), CHR_RA, "user2"));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_EMPTY);
  chr_enter(CHR_S(2), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_t.rooms.room[0].id[0] == 'B');
  CHECK(!chr_subns(CHR_S(1), chr_ns(CHR_RB, 0, 0)));
  CHECK(!chr_pub(CHR_S(1), CHR_RB, "user1"));
}

/* Track "<from>/signal/<to>" is addressed: of the room's sessions only the
 * one holding id <to> may read it. <from> alone publishes it. */
static void test_chatroom_signal_track_addressed(void) {
  static const char* const bad[] = {
      "user1/signal",        "user1/signal/",        "user1/signal/user",
      "user1/signal/user22", "user1/signal/user2/x", "user1/signal//user2",
      "user1/signal/user2/", "user1/signal/user9",   "user1/signal/user0",
      "user1/signal/User2",  "user1/signal/user3",   "user1/signal/user1",
      "/signal/user3",       "user1/signal/\xff",    "user1/signal/status"};
  chr_live_mode(0);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk3));
  CHECK(!chr_sub(CHR_S(2), CHR_RA, "user1/signal/user2")); /* no id yet */
  CHECK(chr_pub(CHR_S(1), CHR_RA, "user1"));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  CHECK(!chr_sub(CHR_S(3), CHR_RA, "user1/signal/user2")); /* no id */
  CHECK(!chr_sub(CHR_S(3), CHR_RA, "user1/signal/user3"));
  CHECK(chr_pub(CHR_S(3), CHR_RA, "user3"));
  CHECK(chr_sub(CHR_S(2), CHR_RA, "user1/signal/user2"));
  CHECK(chr_sub(CHR_S(2), CHR_RA, "user3/signal/user2"));
  CHECK(chr_sub(CHR_S(3), CHR_RA, "user1/signal/user3"));
  CHECK(!chr_sub(CHR_S(3), CHR_RA, "user1/signal/user2"));
  CHECK(!chr_sub(CHR_S(1), CHR_RA, "user1/signal/user2"));
  CHECK(!chr_sub(CHR_S(2), CHR_RB, "user1/signal/user2"));
  CHECK(!chr_sub(CHR_S(9), CHR_RA, "user1/signal/user2"));
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(!chr_sub(CHR_S(2), CHR_RA, bad[i]));
  }
  CHECK(chr_sub(CHR_S(3), CHR_RA, "user1/signals/user2")); /* another kind */
  CHECK(chr_sub(CHR_S(3), CHR_RA, "user1/audio"));
  CHECK(chr_sub(CHR_S(3), CHR_RA, "signal"));
  CHECK(chr_pub(CHR_S(1), CHR_RA, "user1/signal/user2"));
  CHECK(!chr_pub(CHR_S(2), CHR_RA, "user1/signal/user2"));
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(2), 0)->claim == 2);
  chr_t.rooms.ports.event = 0;
}

/* On a transport switch the signals follow the id: the session that took
 * it over reads them, the retired one no longer may. */
static void test_chatroom_signal_follows_id(void) {
  chr_live_mode(0);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_pub(CHR_S(2), CHR_RA, "user2"));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(!chr_sub(CHR_S(3), CHR_RA, "user1/signal/user2"));
  CHECK(chr_pub(CHR_S(3), CHR_RA, "user2"));
  CHECK(chr_sub(CHR_S(3), CHR_RA, "user1/signal/user2"));
  CHECK(!chr_sub(CHR_S(2), CHR_RA, "user1/signal/user2"));
  CHECK(chr_sub(CHR_S(2), CHR_RA, "user1/audio")); /* still a member */
  chr_t.rooms.ports.event = 0;
}

static void test_chatroom_closed_session_stays_out(void) {
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_j3a) == CHATROOM_UNAUTHORIZED);
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(1), 0));
  CHECK(!chr_subns(CHR_S(1), chr_ns(CHR_RA, 0, 0)));
  chr_live_a();
  chatpend_closed(&chr_t, CHR_S(1));
  CHECK(!chr_subns(CHR_S(1), chr_ns(CHR_RA, 0, 0)));
  CHECK(!chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user1")));
}

static void test_chatroom_setup_timeout(void) {
  chr_init();
  chatpend_opened(&chr_t, CHR_S(1), wired_span_cstr("/"), 0);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(1));
  CHECK(wired_cstr_eq(chr_close_why, "no-such-room"));
  chatpend_opened(&chr_t, CHR_S(2), wired_span_cstr(chrfx_path_a1), 0);
  chatpend_opened(&chr_t, CHR_S(3), wired_span_cstr(chrfx_path_a1), 0);
  chatpend_closed(&chr_t, CHR_S(3));
  chatgate_tick(&chr_t, 1000 + CHATPEND_SETUP_MS - 1, CHR_T + 4);
  CHECK(chr_closes == 1);
  chatgate_tick(&chr_t, 1000 + CHATPEND_SETUP_MS, CHR_T + 5);
  CHECK(chr_closes == 2 && chr_close_s == CHR_S(2));
  CHECK(chr_close_code == CHATROOM_UNAUTHORIZED && chr_close_why[0] == 0);
  CHECK(chr_t.rooms.refused[CHATROOM_R_SETUP_TIMEOUT] == 1);
  chatgate_tick(&chr_t, 1000 + 2 * CHATPEND_SETUP_MS, CHR_T + 10);
  CHECK(chr_closes == 2);
}

static void test_chatroom_verify_cap(void) {
  chr_init();
  chr_t.verifies = CHATGATE_VERIFY_CAP;
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "server-busy"));
  /* the cheap checks run before the budget: a wrong u is unauthorized */
  CHECK(chr_admit(CHR_S(1), chrfx_path_a2, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "unauthorized"));
  chatgate_tick(&chr_t, 1024, CHR_T);
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "server-busy"));
  chatgate_tick(&chr_t, 1025, CHR_T); /* the refused token was not spent */
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == 0);
}

/* Ticks the gate at every ms of [from, to), asking for two verifications
 * after each tick; how many were allowed. */
static u32 chr_spend_ms(u64 from, u64 to) {
  u32 n = 0;
  for (u64 ms = from; ms < to; ms++) {
    chatgate_tick(&chr_t, ms, CHR_T);
    n += (u32)chatgate_spend_verify(&chr_t);
    n += (u32)chatgate_spend_verify(&chr_t);
  }
  return n;
}

/* The allowance is per 25 ms of the clock, however often the loop turns. */
static void test_chatgate_verify_per_period(void) {
  chr_init(); /* ticks at 1000 */
  CHECK(chr_spend_ms(1000, 1025) == 8);
  CHECK(chr_spend_ms(1025, 1050) == 8);
  chatgate_tick(&chr_t, 1049, CHR_T); /* the clock stands still */
  CHECK(!chatgate_spend_verify(&chr_t));
  CHECK(chr_spend_ms(900000, 900025) == 8); /* one far jump, one refill */
  CHECK(chr_spend_ms(5, 30) == 8);          /* a clock set back never blocks */
}

/* The first tick may be at any time, 0 included. */
static void test_chatgate_verify_from_zero(void) {
  chatgate_init(&chr_t);
  CHECK(chr_spend_ms(0, 25) == 8);
  CHECK(chr_spend_ms(25, 50) == 8);
}

static void test_chatroom_token_codes(void) {
  static char big[CHATGATE_TOKEN_MAX + 2];
  bytes_memset(big, 'a', sizeof big - 1);
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, "x{") == CHATROOM_MALFORMED_AUTH);
  CHECK(wired_cstr_eq(chr_close_why, "malformed-auth"));
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, big) == CHATROOM_MALFORMED_AUTH);
  chatgate_tick(&chr_t, 2000, CHR_T - 61);
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, chrfx_c1a) == CHATROOM_EXPIRED_AUTH);
  CHECK(wired_cstr_eq(chr_close_why, "expired-auth"));
  CHECK(chr_admit(CHR_S(1), chrfx_path_a1, 0) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "no-such-room"));
}

/* ev, published by s on its 30313 Track. */
static void chr_tap(wired_wt_session* s, const char* ev) {
  chattap_tap(
      &chr_t, s, wired_span_cstr("x"), wired_span_cstr("user1/nostr-30313"),
      wired_span_cstr(ev));
}

/* The host's ended with a broken signature, tapped from s; 1. */
static int chr_tap_badsig(wired_wt_session* s) {
  static char bad[sizeof chrfx_end1];
  usz         i = sizeof bad - 5; /* a hex digit of "sig" */
  bytes_memcpy(bad, chrfx_end1, sizeof bad);
  bad[i] = bad[i] == '0' ? '1' : '0';
  chr_tap(s, bad);
  return 1;
}

/* Only the host's own seat is read: what a guest or another key's member
 * publishes checks nothing, and the host's ended still ends the room. */
static void test_chatroom_tap_host_seat_only(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk3));
  CHECK(chr_t.rooms.room[0].n == 3);
  for (usz i = 2; i <= 3; i++) {
    chr_tap_badsig(CHR_S(i));
    chr_tap(CHR_S(i), chrfx_end1);
    CHECK(chr_t.rooms.room[0].taps == 0 && chr_state(0) == CHATROOM_LIVE);
  }
  chr_tap(CHR_S(1), chrfx_end1);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

/* A host that left and joined again logged in is the host. */
static void test_chatroom_tap_host_rejoined(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  chatroom_detach(&chr_t.rooms, CHR_S(1));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk1));
  chr_tap(CHR_S(3), chrfx_end1);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

/* The host's live and its ended both count within one period. */
static void test_chatroom_tap_live_then_ended(void) {
  chr_live_a();
  chr_tap(CHR_S(1), chrfx_live1);
  CHECK(chr_t.rooms.room[0].open_at == CHR_T + 10);
  CHECK(chr_t.rooms.room[0].taps == 1 && chr_state(0) == CHATROOM_LIVE);
  chr_tap(CHR_S(1), chrfx_end1);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

static void test_chatroom_tap_host_end(void) {
  wired_span ns = wired_span_cstr("x"); /* the hook reads the publisher */
  chr_live_a();
  chattap_tap(
      &chr_t, CHR_S(1), ns, wired_span_cstr("user1/nostr-30313"),
      wired_span_cstr(chrfx_end3));
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chattap_tap(
      &chr_t, CHR_S(9), ns, wired_span_cstr("user1/nostr-30313"),
      wired_span_cstr(chrfx_end1));
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chattap_tap(
      &chr_t, CHR_S(1), ns, wired_span_cstr("user1/chat"),
      wired_span_cstr(chrfx_end1));
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chattap_tap(
      &chr_t, CHR_S(1), ns, wired_span_cstr("user1/nostr-30313"),
      wired_span_cstr(chrfx_end1b)); /* the host's space for room B */
  CHECK(chr_state(0) == CHATROOM_LIVE);
  CHECK(chr_tap_badsig(CHR_S(1)) && chr_state(0) == CHATROOM_LIVE);
  chattap_tap(
      &chr_t, CHR_S(1), ns, wired_span_cstr("user1/nostr-30313"),
      wired_span_cstr(chrfx_end1));
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(wired_cstr_eq(chr_close_why, "room-ended"));
}

static void test_chatroom_goaway_uri(void) {
  char out[256];
  chr_live_a();
  chatpend_goaway_uri(&chr_t.rooms, CHR_S(1), "https://h2/", out, sizeof out);
  CHECK(wired_cstr_eq(
      out,
      "https://h2/"
      "?room=AAAAAAAAAAAAAAAAAAAAAA&host=1b84c5567b126440995d3ed5aaba0"
      "565d71e1834604819ff9c17f5e9d5dd078f"));
  chatpend_goaway_uri(
      &chr_t.rooms, CHR_S(1), "https://h2/?x=1", out, sizeof out);
  CHECK(chr_same(out, "https://h2/?x=1&room=", 21));
  chatpend_goaway_uri(&chr_t.rooms, CHR_S(9), "https://h2/", out, sizeof out);
  CHECK(wired_cstr_eq(out, "https://h2/"));
}

/* path with room id and host as given, padded with "&x=..." to len (0:
 * no padding); the close reason after chatpend_opened ("" when kept). */
static const char* chr_open_path(
    wired_wt_session* s, const char* room, const char* host, usz len) {
  static char path[512];
  int         n = snprintf(path, sizeof path, "/?room=%s&host=%s", room, host);
  if (len > (usz)n) {
    snprintf(path + n, sizeof path - (usz)n, "&x=");
    bytes_memset(path + n + 3, 'a', len - (usz)n - 3);
    path[len] = 0;
  }
  chr_close_why[0] = 0;
  chatpend_opened(&chr_t, s, wired_span_cstr(path), 0);
  return chr_close_why;
}

/* Query bounds (22-char id, 64 lowercase hex, 256-byte path) and a
 * full pending table. */
static void test_chatroom_path_bounds(void) {
  static char up[CHATROOM_HOST_LEN + 1];
  static char h63[CHATROOM_HOST_LEN];
  for (usz i = 0; i < CHATROOM_HOST_LEN; i++) {
    up[i] = (char)(chrfx_pk1[i] >= 'a' ? chrfx_pk1[i] - 32 : chrfx_pk1[i]);
  }
  bytes_memcpy(h63, chrfx_pk1, CHATROOM_HOST_LEN - 1);
  chr_init();
  CHECK(wired_cstr_eq(
      chr_open_path(CHR_S(1), "AAAAAAAAAAAAAAAAAAAAA", chrfx_pk1, 0),
      "no-such-room"));
  CHECK(wired_cstr_eq(
      chr_open_path(CHR_S(1), "AAAAAAAAAAAAAAAAAAAAAAA", chrfx_pk1, 0),
      "no-such-room"));
  CHECK(wired_cstr_eq(chr_open_path(CHR_S(1), CHR_RA, h63, 0), "no-such-room"));
  CHECK(wired_cstr_eq(chr_open_path(CHR_S(1), CHR_RA, up, 0), "no-such-room"));
  CHECK(wired_cstr_eq(
      chr_open_path(CHR_S(1), CHR_RA, chrfx_pk1, CHATPEND_PATH_MAX + 1),
      "no-such-room"));
  CHECK(wired_cstr_eq(
      chr_open_path(CHR_S(1), CHR_RA, chrfx_pk1, CHATPEND_PATH_MAX), ""));
  for (usz i = 2; i <= WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    CHECK(wired_cstr_eq(chr_open_path(CHR_S(i), CHR_RA, chrfx_pk1, 0), ""));
  }
  CHECK(wired_cstr_eq(
      chr_open_path(
          CHR_S(WIRED_MOQTRUN_MAX_SESSIONS + 1), CHR_RA, chrfx_pk1, 0),
      "server-busy"));
}

/* Each room's tap allowance refills with the gate's, once per 25 ms; a
 * slot freed and taken again within the period starts at 0. */
static void test_chatroom_tap_per_period(void) {
  chr_live_a(); /* ticks at 1000 */
  chr_t.rooms.room[1].taps = 2;
  chr_tap_badsig(CHR_S(1));
  for (u64 ms = 1001; ms < 1025; ms++) {
    chatgate_tick(&chr_t, ms, CHR_T);
    chr_tap_badsig(CHR_S(1));
    CHECK(chr_t.rooms.room[0].taps == 2 && chr_t.rooms.room[1].taps == 2);
  }
  chr_tap(CHR_S(1), chrfx_end1);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatgate_tick(&chr_t, 1025, CHR_T);
  CHECK(chr_t.rooms.room[0].taps == 0 && chr_t.rooms.room[1].taps == 0);
  chr_tap_badsig(CHR_S(1));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  chr_enter(CHR_S(2), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  CHECK(chr_t.rooms.room[0].taps == 0);
}

/* The tap has its own budget, two per room and period: once spent, that
 * room's taps wait for the refill, and a valid token is still admitted. */
static void test_chatroom_tap_budget_apart(void) {
  chr_live_a();
  chr_tap_badsig(CHR_S(1));
  chr_tap_badsig(CHR_S(1));
  CHECK(chr_t.rooms.room[0].taps == 2 && chr_t.verifies == 0);
  chr_tap(CHR_S(1), chrfx_end1);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  CHECK(chr_admit(CHR_S(2), chrfx_path_a1, chrfx_j3a) == 0);
  CHECK(chr_t.rooms.room[0].n == 2);
}

/* An auth room by token: p2 creates B, pX joins with a token, a
 * session without one is refused. */
static void test_chatroom_auth_room_token_join(void) {
  chr_init();
  CHECK(chr_admit(CHR_S(1), chrfx_path_b2, chrfx_c2b) == 0);
  CHECK(chr_t.rooms.room[0].auth == 1);
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  CHECK(chr_admit(CHR_S(2), chrfx_path_b2, chrfx_j3b) == 0);
  CHECK(chr_admit(CHR_S(3), chrfx_path_b2, 0) == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "unauthorized"));
  CHECK(chr_t.rooms.room[0].n == 2);
}

static void test_chatlobby_event_json(void) {
  char buf[CHATLOBBY_EVENT_MAX];
  usz  n = chatlobby_event(buf, sizeof buf, 0, 0, CHR_T);
  CHECK(
      n > 0 && wired_cstr_eq(
                   buf,
                   "{\"kind\":20312,\"created_at\":1732400000,\"pubkey\":\"\","
                   "\"content\":\"\",\"tags\":[[\"rooms\",\"0\",\"3\"],"
                   "[\"people\",\"0\",\"12\"]]}"));
  n = chatlobby_event(buf, sizeof buf, 3, 3, CHR_T);
  CHECK(
      n > 0 && wired_cstr_eq(
                   buf,
                   "{\"kind\":20312,\"created_at\":1732400000,\"pubkey\":\"\","
                   "\"content\":\"\",\"tags\":[[\"rooms\",\"3\",\"3\"],"
                   "[\"people\",\"3\",\"12\"]]}"));
  n = chatlobby_event(buf, sizeof buf, 3, 12, CHR_T);
  CHECK(
      n > 0 && wired_cstr_eq(
                   buf,
                   "{\"kind\":20312,\"created_at\":1732400000,\"pubkey\":\"\","
                   "\"content\":\"\",\"tags\":[[\"rooms\",\"3\",\"3\"],"
                   "[\"people\",\"12\",\"12\"]]}"));
  CHECK(chatlobby_event(buf, 10, 0, 0, CHR_T) == 0);
}

static void test_chatlobby_stats_counts_open_rooms(void) {
  u32 open, people;
  chr_fill();
  chatroom_stats(&chr_t.rooms, &open, &people);
  CHECK(open == 3 && people == 3);
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  chatroom_stats(&chr_t.rooms, &open, &people);
  CHECK(open == 2 && people == 2);
  chr_t.rooms.room[1].n = chr_t.rooms.room[2].n = 4;
  chatroom_stats(&chr_t.rooms, &open, &people);
  CHECK(open == 2 && people == 8);
  chr_t.rooms.room[1].state = CHATROOM_ENDING; /* ending room not counted */
  chr_t.rooms.room[1].n     = 2;
  chatroom_stats(&chr_t.rooms, &open, &people);
  CHECK(open == 1 && people == 4);
}

/* chatpend_opened with lobby_port; the close reason ("" when kept). */
static const char* chr_lobby_open(
    wired_wt_session* s, const char* path, int lobby_port) {
  chr_close_why[0] = 0;
  chatpend_opened(&chr_t, s, wired_span_cstr(path), lobby_port);
  return chr_close_why;
}

static void test_chatlobby_path_by_port(void) {
  chr_init();
  CHECK(chr_lobby_open(CHR_S(1), "/?lobby=1", 1)[0] == 0);
  CHECK(chr_closes == 0);
  CHECK(chatpend_kind_of(&chr_t, CHR_S(1)) == CHATPEND_LOBBY);
  CHECK(chr_t.lobby_opened == 1);
  CHECK(
      wired_cstr_eq(chr_lobby_open(CHR_S(2), "/?lobby=1", 0), "no-such-room"));
  CHECK(wired_cstr_eq(
      chr_lobby_open(CHR_S(3), chrfx_path_a1, 1), "no-such-room"));
  CHECK(wired_cstr_eq(chr_lobby_open(CHR_S(4), "/", 1), "no-such-room"));
  CHECK(wired_cstr_eq(
      chr_lobby_open(CHR_S(5), "/?lobby=1&x=1", 1), "no-such-room"));
  CHECK(chatpend_kind_of(&chr_t, CHR_S(2)) != CHATPEND_LOBBY);
  CHECK(chr_t.lobby_opened == 1);
  CHECK(chatlobby_path(wired_span_cstr("/?lobby=0")) == 0);
  CHECK(chatlobby_path(wired_span_cstr(CHATLOBBY_PATH)) == 1);
}

static void test_chatlobby_closes_after_10s_even_after_admit(void) {
  wired_span reason = wired_span_of(0, 0);
  chr_init();
  chr_lobby_open(CHR_S(1), "/?lobby=1", 1);
  CHECK(chatadmit_session(&chr_t, CHR_S(1), 0, &reason) == 0);
  CHECK(chr_closes == 0);
  CHECK(chatpend_kind_of(&chr_t, CHR_S(1)) == CHATPEND_LOBBY);
  chatgate_tick(&chr_t, 6000, CHR_T + 5);
  CHECK(chr_closes == 0);
  chatgate_tick(&chr_t, 10999, CHR_T + 9);
  CHECK(chr_closes == 0);
  chatgate_tick(&chr_t, 11000, CHR_T + 10);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(1));
  CHECK(chr_close_code == CHATROOM_NO_ERROR && chr_close_why[0] == 0);
  CHECK(chatpend_kind_of(&chr_t, CHR_S(1)) != CHATPEND_LOBBY);
  CHECK(chr_t.rooms.refused[CHATROOM_R_NONE] == 0);
  /* The peer leaves first: nothing is left to close at 10 s. */
  chr_lobby_open(CHR_S(2), "/?lobby=1", 1);
  chatpend_closed(&chr_t, CHR_S(2));
  chatgate_tick(&chr_t, 30000, CHR_T + 29);
  CHECK(chr_closes == 1);
}

/* A lobby session is refused a live room's track exactly like a missing
 * room's (with the hub authorizing TRACK_STATUS before the lookup, no
 * room-existence oracle). */
static void test_chatlobby_no_room_oracle(void) {
  chr_live_a();
  chr_lobby_open(CHR_S(2), "/?lobby=1", 1);
  CHECK(!chr_sub(CHR_S(2), CHR_RA, "user1"));
  CHECK(!chr_sub(CHR_S(2), CHR_RB, "user1"));
}

static void test_chatlobby_sub_only_status(void) {
  chr_init();
  chr_lobby_open(CHR_S(1), "/?lobby=1", 1);
  CHECK(chr_sub(CHR_S(1), "lobby", "status"));
  CHECK(!chr_sub(CHR_S(1), "lobby", "user1"));
  CHECK(!chr_sub(CHR_S(1), CHR_RA, "status"));
  CHECK(!chr_subns(CHR_S(1), chr_ns("lobby", 0, 0)));
  CHECK(!chr_pub(CHR_S(1), "lobby", "status"));
  CHECK(!chr_pubns(CHR_S(1), chr_ns("lobby", "user1", 0)));
}

static void test_chatlobby_member_cannot_sub_status(void) {
  chr_live_a();
  CHECK(chr_sub(CHR_S(1), CHR_RA, "user2"));
  CHECK(!chr_sub(CHR_S(1), CHR_RA, "status"));
  CHECK(!chr_sub(CHR_S(1), "lobby", "status"));
}

static void test_chatlobby_log_fields(void) {
  char line[64];
  CHECK(chatlobby_log(line, sizeof line, 0, 2, 1) == 21);
  CHECK(wired_cstr_eq(line, " lobby=2 lobby_busy=1"));
}

/* chatgate_tick: a room due and a pending session due in the same tick --
 * the room ends first (its close recorded before the pending one's), and
 * the verify budget resets. */
static void test_chatgate_tick_order(void) {
  chr_live_a();
  chr_t.rooms.lifetime_ms = 10000;
  chatpend_opened(&chr_t, CHR_S(7), wired_span_cstr(chrfx_path_a1), 0);
  chr_t.verifies = CHATGATE_VERIFY_CAP;
  chatgate_tick(&chr_t, 11000, CHR_T + 10);
  CHECK(chr_closes == 2 && chr_close_s == CHR_S(7)); /* pend expired last */
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(chr_close_code == CHATROOM_UNAUTHORIZED && chr_close_why[0] == 0);
  CHECK(chr_t.rooms.now_ms == 11000 && chr_t.verifies == 0);
}

/* ===================== raw QUIC sessions ===================== */

static wired_moqt_admit_req chr_raw_rq(
    const char* path, const char* tok, int has_authority) {
  chr_tok = (moqctl_token){
      .alias_type = MOQCTL_TOKEN_USE_VALUE,
      .value      = wired_span_cstr(tok ? tok : "")};
  return (wired_moqt_admit_req){
      .token         = tok ? &chr_tok : 0,
      .has_path      = path != 0,
      .path          = wired_span_cstr(path ? path : ""),
      .has_authority = has_authority,
      .authority     = wired_span_cstr(has_authority ? "hub.example" : "")};
}

/* The reason chatadmit_session returned; chr_close_why keeps what the
 * close port received. */
static char chr_raw_why[sizeof chr_close_why];

static u32 chr_raw_setup(
    wired_wt_session* s, const char* path, const char* tok, int has_authority) {
  wired_span           reason = wired_span_of(0, 0);
  wired_moqt_admit_req rq     = chr_raw_rq(path, tok, has_authority);
  u32                  code;
  chatpend_opened_raw(&chr_t, s, 0);
  code = chatadmit_session(&chr_t, s, &rq, &reason);
  wired_span_to_cstr(chr_raw_why, sizeof chr_raw_why, reason);
  return code;
}

/* A raw session opens, then its SETUP carries AUTHORITY, path (0: no
 * PATH) and tok (0: none); the close code. */
static u32 chr_admit_raw(
    wired_wt_session* s, const char* path, const char* tok) {
  return chr_raw_setup(s, path, tok, 1);
}

/* The same without AUTHORITY. */
static u32 chr_admit_raw_noauth(wired_wt_session* s, const char* path) {
  return chr_raw_setup(s, path, 0, 0);
}

/* code and the reason just returned, and what the close port received,
 * are the one refusal a path gets. */
static int chr_raw_bad(u32 code) {
  return code == 0x8 && wired_cstr_eq(chr_raw_why, "invalid-path") &&
         chr_close_code == 0x8 && wired_cstr_eq(chr_close_why, "invalid-path");
}

/* Open room A live in slot 0 (s1), auth room B live in slot 1 (s2). */
static void chr_live_ab(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 1));
  chatroom_verdict(&chr_t.rooms, 1, chr_t.rooms.room[1].nonce, 1);
  CHECK(chr_t.rooms.room[0].auth == 0 && chr_state(0) == CHATROOM_LIVE);
  CHECK(chr_t.rooms.room[1].auth == 1 && chr_state(1) == CHATROOM_LIVE);
  chr_closes = 0;
}

static void test_chatraw_open_room_admits(void) {
  chr_live_ab();
  CHECK(chr_admit_raw(CHR_S(3), chrfx_path_a1, 0) == 0);
  CHECK(chr_t.rooms.room[0].n == 2 && chr_closes == 0);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0) != 0);
  CHECK(chatpend_of(&chr_t, CHR_S(3)) == 0);
  CHECK(chr_t.rooms.refused[CHATROOM_R_NONE] == 1);
}

/* A valid NIP-98 token on a raw SETUP changes nothing: the session is a
 * guest, the token is never read (no verification, no replay entry). */
static void test_chatraw_open_room_token_unread(void) {
  chr_live_ab();
  CHECK(chr_admit_raw(CHR_S(3), chrfx_path_a1, chrfx_j3a) == 0);
  CHECK(chr_t.rooms.room[0].n == 2 && chr_closes == 0);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0) != 0);
  CHECK(chr_replay_n() == 0 && chr_t.verifies == 0);
}

/* A room that asks for a login is a wrong path to a raw session, with or
 * without a token: the token is not even read. */
static void test_chatraw_auth_room_invalid_path(void) {
  chr_live_ab();
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), chrfx_path_b2, 0)));
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), chrfx_path_b2, chrfx_j3b)));
  CHECK(chr_t.rooms.room[1].n == 1 && chr_closes == 2);
  CHECK(chr_replay_n() == 0 && chr_t.verifies == 0);
  CHECK(chatpend_of(&chr_t, CHR_S(3)) == 0);
}

static void test_chatraw_no_path(void) {
  chr_live_ab();
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), 0, 0)));
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(3) && chr_close_code == 0x8);
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
}

static void test_chatraw_unknown_room(void) {
  chr_live_ab();
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), chrfx_path_c1, 0)));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), chrfx_path_a1, 0)));
  chr_init(); /* A, still verifying */
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(3), chrfx_path_a1, 0)));
  CHECK(chr_t.rooms.room[0].n == 1);
}

/* "/?room=<room>&host=<host><tail>", padded with 'a' to len (0: none). */
static const char* chr_raw_path(
    const char* room, const char* host, const char* tail, usz len) {
  static char path[512];
  usz         n =
      (usz)snprintf(path, sizeof path, "/?room=%s&host=%s%s", room, host, tail);
  if (len > n) {
    bytes_memset(path + n, 'a', len - n);
    path[len] = 0;
  }
  return path;
}

/* The PATH is read by the reader of the CONNECT :path: any key order,
 * extra keys, nothing decoded. */
static void test_chatraw_query_shapes(void) {
  static char up[CHATROOM_HOST_LEN + 1];
  static char swapped[160];
  static char host_only[96];
  static char pct[sizeof CHR_RA + 2];
  for (usz i = 0; i < CHATROOM_HOST_LEN; i++) {
    up[i] = (char)(chrfx_pk1[i] >= 'a' ? chrfx_pk1[i] - 32 : chrfx_pk1[i]);
  }
  snprintf(swapped, sizeof swapped, "/?host=%s&room=%s", chrfx_pk1, CHR_RA);
  snprintf(host_only, sizeof host_only, "/?host=%s", chrfx_pk1);
  /* the live room's own id, first character percent-encoded: a reader
   * that decoded "%41" would name room A and admit */
  CHECK(CHR_RA[0] == 0x41);
  snprintf(pct, sizeof pct, "%%41%s", &CHR_RA[1]);
  chr_live_a();
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(5), "", 0)));
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(5), "/", 0)));
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(5), "/?room=" CHR_RA, 0)));
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(5), host_only, 0)));
  CHECK(chr_raw_bad(chr_admit_raw(
      CHR_S(5), chr_raw_path("AAAAAAAAAAAAAAAAAAAAA", chrfx_pk1, "", 0), 0)));
  CHECK(
      chr_raw_bad(chr_admit_raw(CHR_S(5), chr_raw_path(CHR_RA, up, "", 0), 0)));
  CHECK(chr_raw_bad(chr_admit_raw(
      CHR_S(5), chr_raw_path(CHR_RA, chrfx_pk1, "&x=", CHATPEND_PATH_MAX + 1),
      0)));
  CHECK(chr_raw_bad(chr_admit_raw(CHR_S(5), CHATLOBBY_PATH, 0)));
  CHECK(chr_raw_bad(
      chr_admit_raw(CHR_S(5), chr_raw_path(pct, chrfx_pk1, "", 0), 0)));
  CHECK(chr_t.rooms.room[0].n == 1 && chr_closes == 9);
  CHECK(chr_admit_raw(CHR_S(2), swapped, 0) == 0);
  CHECK(
      chr_admit_raw(CHR_S(3), chr_raw_path(CHR_RA, chrfx_pk1, "&x=1", 0), 0) ==
      0);
  CHECK(
      chr_admit_raw(
          CHR_S(4), chr_raw_path(CHR_RA, chrfx_pk1, "&x=", CHATPEND_PATH_MAX),
          0) == 0);
  CHECK(chr_t.rooms.room[0].n == 4 && chr_closes == 9);
}

/* What a raw peer may not enter all looks the same from outside: a room
 * that asks for a login, no such room, no PATH, a full room. */
static void test_chatraw_one_answer(void) {
  static const char* const path[4] = {
      chrfx_path_b2, chrfx_path_c1, 0, chrfx_path_a1};
  u32  code[4], sent[4];
  char why[4][sizeof chr_close_why], sent_why[4][sizeof chr_close_why];
  chr_live_ab();
  for (usz i = 2; i <= CHATROOM_PEOPLE; i++) {
    CHECK(chr_admit_raw(CHR_S(i + 1), chrfx_path_a1, 0) == 0);
  }
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE);
  CHECK(chr_admit_raw(CHR_S(9), chrfx_path_a1, 0) != 0);
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE);
  bytes_memset(why, 0, sizeof why);
  bytes_memset(sent_why, 0, sizeof sent_why);
  for (usz i = 0; i < 4; i++) {
    chr_close_code   = 0;
    chr_close_why[0] = 0;
    code[i]          = chr_admit_raw(CHR_S(9), path[i], 0);
    sent[i]          = chr_close_code;
    bytes_memcpy(why[i], chr_raw_why, sizeof why[i]);
    bytes_memcpy(sent_why[i], chr_close_why, sizeof sent_why[i]);
  }
  for (usz i = 0; i < 4; i++) {
    CHECK(code[i] == 0x8 && wired_cstr_eq(why[i], "invalid-path"));
    CHECK(chr_same(why[i], why[0], sizeof why[0]));
    CHECK(sent[i] == 0x8 && wired_cstr_eq(sent_why[i], "invalid-path"));
    CHECK(chr_same(sent_why[i], sent_why[0], sizeof sent_why[0]));
  }
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE);
  CHECK(chr_t.rooms.refused[CHATROOM_R_ROOM_FULL] == 0);
}

/* AUTHORITY is judged before PATH. */
static void test_chatraw_no_authority(void) {
  chr_live_ab();
  CHECK(chr_admit_raw_noauth(CHR_S(3), chrfx_path_a1) == 0x19);
  CHECK(wired_cstr_eq(chr_close_why, "invalid-authority"));
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(3) && chr_close_code == 0x19);
  CHECK(chr_t.rooms.room[0].n == 1);
  CHECK(chatpend_of(&chr_t, CHR_S(3)) == 0);
  CHECK(chr_admit_raw_noauth(CHR_S(3), 0) == 0x19);
  CHECK(wired_cstr_eq(chr_raw_why, "invalid-authority"));
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_AUTHORITY] == 2);
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 0);
  CHECK(chr_admit_raw(CHR_S(3), chrfx_path_a1, 0) == 0);
  CHECK(chr_t.rooms.room[0].n == 2);
}

/* A raw peer that never sends SETUP does not hold its record. */
static void test_chatraw_setup_timeout(void) {
  chr_init();
  chatpend_opened_raw(&chr_t, CHR_S(1), 0);
  CHECK(chatpend_kind_of(&chr_t, CHR_S(1)) == CHATPEND_RAW);
  chatgate_tick(&chr_t, 1000 + 4999, CHR_T + 4);
  CHECK(chr_closes == 0 && chatpend_of(&chr_t, CHR_S(1)) != 0);
  chatgate_tick(&chr_t, 1000 + 5000, CHR_T + 5);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(1));
  CHECK(chr_close_code == chatroom_reason_code(CHATROOM_R_SETUP_TIMEOUT));
  CHECK(chr_close_code != 0x8 && chr_close_why[0] == 0);
  CHECK(chr_t.rooms.refused[CHATROOM_R_SETUP_TIMEOUT] == 1);
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 0);
  CHECK(chatpend_of(&chr_t, CHR_S(1)) == 0);
}

static void test_chatraw_lobby_port_refused(void) {
  chr_init();
  chatpend_opened_raw(&chr_t, CHR_S(1), 1);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(1) && chr_close_code == 0x8);
  CHECK(wired_cstr_eq(chr_close_why, "invalid-path"));
  CHECK(chatpend_of(&chr_t, CHR_S(1)) == 0 && chr_t.lobby_opened == 0);
}

static void test_chatraw_pending_full_busy(void) {
  chr_init();
  for (usz i = 1; i <= WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    chatpend_opened_raw(&chr_t, CHR_S(i), 0);
  }
  CHECK(chr_closes == 0);
  chatpend_opened_raw(&chr_t, CHR_S(WIRED_MOQTRUN_MAX_SESSIONS + 1), 0);
  CHECK(chr_closes == 1 && wired_cstr_eq(chr_close_why, "server-busy"));
  CHECK(chr_close_code == chatroom_reason_code(CHATROOM_R_BUSY));
  CHECK(chr_close_code != 0x8);
  CHECK(chatpend_of(&chr_t, CHR_S(WIRED_MOQTRUN_MAX_SESSIONS + 1)) == 0);
}

/* A SETUP on a session the gate never saw open: nobody enters. */
static void test_chatraw_no_record_unauthorized(void) {
  wired_span           reason = wired_span_of(0, 0);
  wired_moqt_admit_req rq     = chr_raw_rq(chrfx_path_a1, 0, 1);
  chr_live_a();
  CHECK(chatadmit_session(&chr_t, CHR_S(2), &rq, &reason) == 0x2);
  CHECK(chr_closes == 1 && chr_close_code == CHATROOM_UNAUTHORIZED);
  CHECK(chr_t.rooms.room[0].n == 1);
}

/* The handler is picked by how the session opened, never by what its
 * SETUP carries. */
static void test_chatraw_wt_join_unchanged(void) {
  wired_span           reason = wired_span_of(0, 0);
  wired_moqt_admit_req rq     = chr_raw_rq(0, 0, 0);
  chr_live_a();
  CHECK(chr_admit(CHR_S(2), chrfx_path_a1, 0) == 0);
  CHECK(chr_t.rooms.room[0].n == 2);
  chatpend_opened(&chr_t, CHR_S(3), wired_span_cstr(chrfx_path_a1), 0);
  CHECK(chatadmit_session(&chr_t, CHR_S(3), &rq, &reason) == 0);
  CHECK(chr_t.rooms.room[0].n == 3 && chr_closes == 0);
}

/* ===== moq-go's captured SETUPs (moqgo_golden.h) =====
 * What the gate answers the bytes the Go client sent, each against the
 * room state of the live run; the expected code is the one the client
 * reported. */

/* The run's open room (auth 0) or its auth room (1), live in slot 0 with
 * s1 its creator. */
static void chr_moqgo_room(int auth) {
  const char* id   = auth ? moqgo_room_auth : moqgo_room_open;
  const char* host = auth ? moqgo_host_auth : moqgo_host_open;
  chr_init();
  chr_enter(CHR_S(1), chr_create(id, host, "alice@d1.example", auth));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  CHECK(chr_state(0) == CHATROOM_LIVE && chr_t.rooms.room[0].auth == auth);
  chr_closes = 0;
}

/* A raw session opens on s and sends the captured control-stream bytes:
 * SETUP Type AF 00, a 16-bit Length, the options read at draft 22. The
 * close code of the admission. */
static u32 chr_moqgo_admit(wired_wt_session* s, const u8* b, usz n) {
  moqctl_setup m      = {0};
  usz          off    = 0;
  wired_span   reason = wired_span_of(0, 0);
  u32          code;
  CHECK(n > 4 && b[0] == 0xAF && b[1] == 0x00);
  CHECK((((usz)b[2] << 8) | b[3]) == n - 4);
  CHECK(
      moqctl_setup_take_v(MOQVER_D22, wired_span_of(b + 4, n - 4), &off, &m) ==
      MOQCTL_OK);
  chatpend_opened_raw(&chr_t, s, 0);
  code = chatadmit_session(
      &chr_t, s,
      &(wired_moqt_admit_req){
          .has_path      = m.has_path,
          .path          = m.path,
          .has_authority = m.has_authority,
          .authority     = m.authority},
      &reason);
  wired_span_to_cstr(chr_raw_why, sizeof chr_raw_why, reason);
  return code;
}

#define CHR_MOQGO(a) CHR_S(3), a, sizeof a

static void test_chatraw_moqgo_join(void) {
  chr_moqgo_room(0);
  CHECK(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_join)) == 0);
  CHECK(chr_t.rooms.room[0].n == 2 && chr_closes == 0);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0) != 0);
  CHECK(chr_t.rooms.refused[CHATROOM_R_NONE] == 1);
}

static void test_chatraw_moqgo_auth_room(void) {
  chr_moqgo_room(1);
  CHECK(chr_raw_bad(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_auth_room))));
  CHECK(chr_t.rooms.room[0].n == 1 && chr_closes == 1);
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
}

static void test_chatraw_moqgo_unknown_room(void) {
  chr_moqgo_room(0);
  CHECK(chr_raw_bad(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_unknown_room))));
  CHECK(chr_t.rooms.room[0].n == 1 && chr_closes == 1);
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
}

/* The join bytes once more, the room holding CHATROOM_PEOPLE members. */
static void test_chatraw_moqgo_full_room(void) {
  chr_moqgo_room(0);
  for (usz i = 2; i <= CHATROOM_PEOPLE; i++) {
    chatroom_who w = chr_join(moqgo_room_open, moqgo_host_open, 0);
    CHECK(chr_enter(CHR_S(3 + i), w) == CHATROOM_R_NONE);
  }
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE);
  CHECK(chr_raw_bad(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_join))));
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE && chr_closes == 1);
}

/* Upstream's SETUP for a URI with no path: no PATH option at all. */
static void test_chatraw_moqgo_no_path(void) {
  chr_moqgo_room(0);
  CHECK(chr_raw_bad(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_no_path))));
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
}

/* The same URI from the patched client: PATH present, zero length. */
static void test_chatraw_moqgo_empty_path(void) {
  chr_moqgo_room(0);
  CHECK(chr_raw_bad(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_empty_path))));
  CHECK(chr_t.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
}

static void test_chatraw_moqgo_no_authority(void) {
  chr_moqgo_room(0);
  CHECK(chr_moqgo_admit(CHR_MOQGO(moqgo_setup_no_authority)) == 0x19);
  CHECK(wired_cstr_eq(chr_raw_why, "invalid-authority"));
  CHECK(chr_closes == 1 && chr_close_code == 0x19);
  CHECK(wired_cstr_eq(chr_close_why, "invalid-authority"));
  CHECK(chr_t.rooms.room[0].n == 1);
}

static void test_chatraw(void) {
  test_chatraw_open_room_admits();
  test_chatraw_open_room_token_unread();
  test_chatraw_auth_room_invalid_path();
  test_chatraw_no_path();
  test_chatraw_unknown_room();
  test_chatraw_query_shapes();
  test_chatraw_one_answer();
  test_chatraw_no_authority();
  test_chatraw_setup_timeout();
  test_chatraw_lobby_port_refused();
  test_chatraw_pending_full_busy();
  test_chatraw_no_record_unauthorized();
  test_chatraw_wt_join_unchanged();
  test_chatraw_moqgo_join();
  test_chatraw_moqgo_auth_room();
  test_chatraw_moqgo_unknown_room();
  test_chatraw_moqgo_full_room();
  test_chatraw_moqgo_no_path();
  test_chatraw_moqgo_empty_path();
  test_chatraw_moqgo_no_authority();
}

void test_chatgate(void) {
  test_chatraw();
  test_chatroom_path_bounds();
  test_chatroom_tap_budget_apart();
  test_chatroom_tap_per_period();
  test_chatroom_tap_host_seat_only();
  test_chatroom_tap_host_rejoined();
  test_chatroom_tap_live_then_ended();
  test_chatgate_verify_per_period();
  test_chatgate_verify_from_zero();
  test_chatroom_auth_room_token_join();
  test_chatroom_invalid_token_spends_nothing();
  test_chatroom_refused_token_not_spent();
  test_chatroom_admit_ended_closes();
  test_chatroom_token_once();
  test_chatroom_replay_full_busy();
  test_chatroom_host_mismatch();
  test_chatroom_moqt_public_url_admits();
  test_chatroom_id_claims();
  test_chatroom_id_handover();
  test_chatroom_full_handover();
  test_chatroom_ns_confinement();
  test_chatroom_signal_track_addressed();
  test_chatroom_signal_follows_id();
  test_chatroom_closed_session_stays_out();
  test_chatroom_setup_timeout();
  test_chatroom_verify_cap();
  test_chatroom_token_codes();
  test_chatroom_tap_host_end();
  test_chatroom_goaway_uri();
  test_chatlobby_event_json();
  test_chatlobby_stats_counts_open_rooms();
  test_chatlobby_path_by_port();
  test_chatlobby_closes_after_10s_even_after_admit();
  test_chatlobby_sub_only_status();
  test_chatlobby_no_room_oracle();
  test_chatlobby_member_cannot_sub_status();
  test_chatlobby_log_fields();
  test_chatgate_tick_order();
}
