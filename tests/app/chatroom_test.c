/* moqt_chat's room domain (examples/moqt_chat/server/room/; behaviour in
 * examples/moqt_chat/server.md): the join and create rules, the room
 * lifecycle, membership and the event port. The gate, NIP-05 client and
 * srv/cli layers are tested in chatgate_test.c, chatnip05_test.c and
 * chatsrv_test.c. */
#include "chat_fixture.h"

static void test_chatroom_create_goes_live(void) {
  chr_init();
  CHECK(
      chr_enter(
          CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0)) ==
      CHATROOM_R_NONE);
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_t.rooms.room[0].n == 1);
  CHECK(chr_asks == 1 && chr_ask_slot == 0);
  CHECK(chr_ask_nonce == chr_t.rooms.room[0].nonce);
  CHECK(wired_cstr_eq(chr_ask_nip05, "alice@d1.example"));
  chatroom_verdict(&chr_t.rooms, 0, chr_ask_nonce, 1);
  CHECK(chr_state(0) == CHATROOM_LIVE && chr_closes == 0);
}

static void test_chatroom_two_rooms(void) {
  chr_live_a();
  CHECK(
      chr_enter(CHR_S(2), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 1)) ==
      CHATROOM_R_NONE);
  CHECK(chr_state(0) == CHATROOM_LIVE && chr_state(1) == CHATROOM_VERIFYING);
  CHECK(chr_t.rooms.room[1].auth == 1);
  CHECK(chr_t.rooms.room[0].id[0] == 'A' && chr_t.rooms.room[1].id[0] == 'B');
  CHECK(chr_t.rooms.room[0].nonce != chr_t.rooms.room[1].nonce);
}

static void test_chatroom_no_free_slot(void) {
  chatroom     before[WIRED_MOQT_CHAT_MAX_ROOMS];
  chatroom_who w = chr_create("DDDDDDDDDDDDDDDDDDDDDA", CHR_K4, "d@d4.x", 0);
  chr_fill();
  bytes_memcpy(before, chr_t.rooms.room, sizeof before);
  CHECK(chr_enter(CHR_S(9), w) == CHATROOM_R_NO_SLOTS);
  CHECK(chr_same(before, chr_t.rooms.room, sizeof before));
}

static void test_chatroom_no_such_room(void) {
  chr_live_a();
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RC, chrfx_pk1, 0)) ==
      CHATROOM_R_NO_SUCH_ROOM);
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RC, chrfx_pk1, chrfx_pk3)) ==
      CHATROOM_R_NO_SUCH_ROOM);
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chr_state(0) == CHATROOM_FREE);
  /* a live room that just ended answers room-ended */
  CHECK(
      chr_enter(CHR_S(1), chr_join(CHR_RA, chrfx_pk1, 0)) == CHATROOM_R_ENDED);
}

static void test_chatroom_room_full(void) {
  chr_live_a();
  for (usz i = 2; i <= CHATROOM_PEOPLE; i++) {
    CHECK(
        chr_enter(CHR_S(i), chr_join(CHR_RA, chrfx_pk1, 0)) == CHATROOM_R_NONE);
  }
  CHECK(
      chr_enter(CHR_S(9), chr_join(CHR_RA, chrfx_pk1, 0)) ==
      CHATROOM_R_ROOM_FULL);
  CHECK(chr_t.rooms.room[0].n == CHATROOM_PEOPLE);
}

static void test_chatroom_auth_room_needs_token(void) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 1));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RB, chrfx_pk2, 0)) ==
      CHATROOM_R_UNAUTHORIZED);
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RB, chrfx_pk2, chrfx_pk3)) ==
      CHATROOM_R_NONE);
}

static void test_chatroom_verifying_only_creator(void) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 1));
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RB, chrfx_pk2, chrfx_pk1)) ==
      CHATROOM_R_NO_SUCH_ROOM);
  CHECK(
      chr_enter(CHR_S(2), chr_join(CHR_RB, chrfx_pk2, 0)) ==
      CHATROOM_R_NO_SUCH_ROOM);
}

static void test_chatroom_creator_rejoins_verifying(void) {
  usz          slot = 9;
  chatroom_who w    = chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0);
  chr_init();
  chr_enter(CHR_S(1), w);
  chatroom_detach(&chr_t.rooms, CHR_S(1));
  CHECK(
      chatroom_decide(&chr_t.rooms, &w, &slot) == CHATROOM_R_NONE && slot == 0);
  chatroom_enter(&chr_t.rooms, CHR_S(2), &w, slot);
  CHECK(chr_t.rooms.room[0].n == 1 && chr_asks == 1);
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
}

static void test_chatroom_nip05_fail_or_timeout(void) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 0);
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(chr_closes == 1 && chr_close_s == CHR_S(1));
  CHECK(chr_close_code == CHATROOM_UNAUTHORIZED);
  CHECK(wired_cstr_eq(chr_close_why, "nip05-unverified"));
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  chatgate_tick(&chr_t, 1000 + CHATROOM_VERIFY_MS - 1, CHR_T + 2);
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  chatgate_tick(&chr_t, 1000 + CHATROOM_VERIFY_MS, CHR_T + 3);
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(wired_cstr_eq(chr_close_why, "nip05-unverified"));
}

static void test_chatroom_late_verdict_ignored(void) {
  u64 old;
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  old = chr_t.rooms.room[0].nonce;
  chatgate_tick(&chr_t, 1000 + CHATROOM_VERIFY_MS, CHR_T + 3);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chr_enter(CHR_S(2), chr_create(CHR_RA, chrfx_pk3, "x@d1.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_t.rooms.room[0].nonce != old);
  chatroom_verdict(&chr_t.rooms, 0, old, 1);
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  old = chr_t.rooms.room[0].nonce;
  chatroom_verdict(&chr_t.rooms, 0, old, 0);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chatroom_verdict(&chr_t.rooms, 0, old, 1);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

static void test_chatroom_host_end(void) {
  chr_live_a();
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 0, CHR_T + 20);
  CHECK(
      chr_state(0) == CHATROOM_LIVE &&
      chr_t.rooms.room[0].open_at == CHR_T + 20);
  CHECK(chatroom_host_news(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 20));
  CHECK(chatroom_host_news(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S));
  CHECK(!chatroom_host_news(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S + 1));
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 20);
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(chr_close_code == CHATROOM_NO_ERROR);
  CHECK(wired_cstr_eq(chr_close_why, "room-ended"));
}

/* The newest "open" is recorded, so an older "ended" changes nothing;
 * neither does one from before the room. */
static void test_chatroom_host_end_ignores_ended_older_than_open(void) {
  chr_live_a();
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 0, CHR_T + 20);
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 0, CHR_T + 10);
  CHECK(chr_t.rooms.room[0].open_at == CHR_T + 20);
  CHECK(!chatroom_host_news(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 19));
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 19);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chr_live_a();
  CHECK(!chatroom_host_news(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T - 1));
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T - 1);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

static void test_chatroom_lifetime(void) {
  chr_live_a();
  chr_t.rooms.lifetime_ms = 10000;
  chr_t.rooms.alone_ms    = 1000000;
  chatgate_tick(&chr_t, 1000 + 9999, CHR_T + 9);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatgate_tick(&chr_t, 1000 + 10000, CHR_T + 10);
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(wired_cstr_eq(chr_close_why, "room-ended"));
}

/* An id that just ended is not created again (a host page that lost
 * the close and auto-rejoins with its create tags would resurrect it):
 * refused room-ended for CHATROOM_GONE_MS, then free again. */
static void test_chatroom_no_resurrect(void) {
  chr_live_a();
  chr_t.rooms.lifetime_ms = 10000;
  chatgate_tick(&chr_t, 1000 + 10000, CHR_T + 10);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chr_closes = 0;
  CHECK(
      chr_enter(
          CHR_S(5), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0)) ==
      CHATROOM_R_ENDED);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chatgate_tick(&chr_t, 1000 + 10000 + CHATROOM_GONE_MS, CHR_T + 70);
  CHECK(
      chr_enter(
          CHR_S(5), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0)) ==
      CHATROOM_R_NONE);
}

/* create + verdict ok for id, as key pk1 (one live room at a time). */
static void chr_live_id(const char* id) {
  chr_enter(CHR_S(1), chr_create(id, chrfx_pk1, "alice@d1.example", 0));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
}

static chatroom_reason chr_recreate(const char* id) {
  return chr_enter(CHR_S(5), chr_create(id, chrfx_pk1, "alice@d1.example", 0));
}

/* The host-end path in the same ms as the next create (even and odd
 * now), and the 60 s boundary: 59.999 s refused, 60.000 s allowed, stamped
 * with the time of the end (also for a tick-time end). */
static void test_chatroom_tombstone_timing(void) {
  chr_live_a(); /* now 1000: even */
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 1);
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(chr_recreate(CHR_RA) == CHATROOM_R_ENDED); /* same ms */
  chatgate_tick(&chr_t, 1000 + CHATROOM_GONE_MS - 1, CHR_T + 60);
  CHECK(chr_recreate(CHR_RA) == CHATROOM_R_ENDED);
  chatgate_tick(&chr_t, 1000 + CHATROOM_GONE_MS, CHR_T + 61);
  CHECK(chr_recreate(CHR_RA) == CHATROOM_R_NONE);
  chr_live_a();
  chr_t.rooms.lifetime_ms = 10000;
  chatgate_tick(&chr_t, 1000 + 10001, CHR_T + 10); /* ends at 11001 */
  chatgate_tick(&chr_t, 11001 + CHATROOM_GONE_MS - 1, CHR_T + 70);
  CHECK(chr_recreate(CHR_RA) == CHATROOM_R_ENDED);
}

/* Only a room that reached live leaves a tombstone (a verifying
 * room's self-signed end must not evict others); while it lasts every
 * join and create of the id gets room-ended, a wrong signer and a guest
 * without create tags included (the room did end; its id is known only to
 * invite holders). */
static void test_chatroom_tombstone_all(void) {
  chatroom_who w;
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 1); /* still verifying */
  CHECK(chr_state(0) == CHATROOM_FREE);
  CHECK(chr_recreate(CHR_RA) == CHATROOM_R_NONE);
  chr_live_a();
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 1);
  w        = chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0);
  w.pubkey = wired_span_cstr(chrfx_pk2); /* not the link's host */
  CHECK(chr_enter(CHR_S(6), w) == CHATROOM_R_ENDED);
  CHECK(
      chr_enter(CHR_S(7), chr_join(CHR_RA, chrfx_pk1, 0)) == CHATROOM_R_ENDED);
}

/* 2 x MAX_ROOMS tombstones, the oldest evicted first. */
static void test_chatroom_tombstone_ring(void) {
  static const char* const ids[] = {
      "DDDDDDDDDDDDDDDDDDDDDA", "EEEEEEEEEEEEEEEEEEEEEA",
      "FFFFFFFFFFFFFFFFFFFFFA", "GGGGGGGGGGGGGGGGGGGGGA",
      "HHHHHHHHHHHHHHHHHHHHHA", "IIIIIIIIIIIIIIIIIIIIIA",
      "JJJJJJJJJJJJJJJJJJJJJA"};
  chr_init();
  for (usz i = 0; i < 2 * WIRED_MOQT_CHAT_MAX_ROOMS + 1; i++) {
    chr_live_id(ids[i]);
    chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + 1);
  }
  CHECK(chr_recreate(ids[1]) == CHATROOM_R_ENDED);
  CHECK(chr_recreate(ids[2 * WIRED_MOQT_CHAT_MAX_ROOMS]) == CHATROOM_R_ENDED);
  CHECK(chr_recreate(ids[0]) == CHATROOM_R_NONE); /* evicted */
}

static void test_chatroom_alone_restarts(void) {
  chr_live_a();
  chr_t.rooms.alone_ms = 1000;
  chatgate_tick(&chr_t, 1500, CHR_T);
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  chatgate_tick(&chr_t, 3000, CHR_T + 2);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatroom_detach(&chr_t.rooms, CHR_S(2));
  chatgate_tick(&chr_t, 3999, CHR_T + 2);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatgate_tick(&chr_t, 4000, CHR_T + 3);
  CHECK(chr_state(0) == CHATROOM_FREE && chr_close_s == CHR_S(1));
}

static void test_chatroom_empty_grace(void) {
  chr_live_a();
  chr_t.rooms.empty_ms = 2000;
  chatroom_detach(&chr_t.rooms, CHR_S(1));
  CHECK(chr_t.rooms.room[0].n == 0);
  chatgate_tick(&chr_t, 2999, CHR_T + 1);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatgate_tick(&chr_t, 3000, CHR_T + 2);
  CHECK(chr_state(0) == CHATROOM_FREE && chr_closes == 0);
}

static void test_chatroom_end_closes_members(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(1), wired_span_cstr("user1")));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(2), wired_span_cstr("user2")));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_LIFETIME);
  CHECK(chr_closes == 2 && chr_close_code == CHATROOM_NO_ERROR);
  CHECK(wired_cstr_eq(chr_close_why, "room-ended"));
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(1), 0));
  CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(2), 0));
  CHECK(chr_t.rooms.room[0].n == 0 && chr_t.rooms.room[0].m[0].claim == 0);
}

/* A close recorder that notes the overlap count seen while ending. */
static u32 chr_end_dup;

static void chr_close_dup(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  (void)ctx;
  (void)s;
  (void)code;
  (void)reason;
  chr_end_dup |= chr_t.rooms.room[0].dup;
}

/* Ending a room with a same-key pair drops the overlap count first, so
 * chatroom_people never wraps while the members are kicked. */
static void test_chatroom_end_pair_no_wrap(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chr_t.rooms.room[0].dup == 1);
  chr_t.rooms.ports.close = chr_close_dup;
  chr_end_dup             = 0;
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_LIFETIME);
  CHECK(chr_end_dup == 0 && chr_state(0) == CHATROOM_FREE);
}

/* A key's two sessions, CHR_S(3) with the id, CHR_S(2) retired. */
static chatroom* chr_pair(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(2), wired_span_cstr("user2")));
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(3), wired_span_cstr("user2")));
  return &chr_t.rooms.room[0];
}

/* One set aside comes back as it was, or leaves as a detach would. */
static void test_chatroom_aside(void) {
  chatroom* r = chr_pair();
  for (usz i = 2; i < 4; i++) { /* either of the pair */
    chatroom_aside(&chr_t.rooms, CHR_S(i));
    CHECK(r->n == 2 && r->dup == 0 && chatroom_people(r) == 2);
    CHECK(!chatroom_member_of(&chr_t.rooms, CHR_S(i), 0));
    chatroom_settle(&chr_t.rooms, 0);
    CHECK(r->n == 3 && r->dup == 1 && chr_closes == 0);
  }
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(3), 0)->claim == 2);
  chatroom_aside(&chr_t.rooms, CHR_S(3)); /* the retired one goes too */
  chatroom_settle(&chr_t.rooms, 1);
  CHECK(r->n == 1 && r->dup == 0 && chr_closes == 1);
  CHECK(wired_cstr_eq(chr_close_why, "replaced"));
  chatroom_aside(&chr_t.rooms, CHR_S(7)); /* no member */
  chatroom_settle(&chr_t.rooms, 0);
  CHECK(r->n == 1 && r->dup == 0);
}

/* Its key has a pair again: the newcomer's, which stays one. */
static void test_chatroom_aside_same_key(void) {
  chatroom* r = chr_pair();
  chatroom_aside(&chr_t.rooms, CHR_S(2));
  chr_enter(CHR_S(4), chr_join(CHR_RA, chrfx_pk1, chrfx_pk2));
  CHECK(chatauth_claim(&chr_t.rooms, CHR_S(4), wired_span_cstr("user2")));
  chatroom_settle(&chr_t.rooms, 1);
  CHECK(r->n == 3 && r->dup == 1 && chr_closes == 0);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(4), 0)->claim == 2);
}

static void test_chatroom_slot_freed_once(void) {
  chr_live_a();
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  chr_enter(CHR_S(5), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_t.rooms.room[0].n == 1);
  chatpend_closed(&chr_t, CHR_S(1));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[1], CHATROOM_END_HOST);
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_t.rooms.room[0].n == 1);
  CHECK(chatroom_member_of(&chr_t.rooms, CHR_S(5), 0) != 0);
}

/* A close recorder that also tries to join room A and to publish as the
 * closed member (both must fail while A is ending). */
static chatroom_reason chr_during;
static int             chr_during_grant;

static void chr_close_rejoin(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  chatroom_who w = chr_join(CHR_RA, chrfx_pk1, 0);
  usz          slot;
  moqctl_ftn   f = {0};
  chr_close(ctx, s, code, reason);
  chr_during       = chatroom_decide(&chr_t.rooms, &w, &slot);
  f.ns.fields[0]   = wired_span_cstr("wired");
  f.ns.fields[1]   = wired_span_cstr("moqt_chat");
  f.ns.fields[2]   = wired_span_cstr(CHR_RA);
  f.ns.n           = 3;
  f.name           = wired_span_cstr("user1");
  chr_during_grant = chatauth_authorize_pub(&chr_t, CHR_S(2), &f, 0);
}

static void test_chatroom_no_join_while_ending(void) {
  chr_live_a();
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  chatauth_claim(&chr_t.rooms, CHR_S(2), wired_span_cstr("user1"));
  chr_t.rooms.ports.close = chr_close_rejoin;
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chr_during == CHATROOM_R_NO_SUCH_ROOM && chr_during_grant == 0);
}

/* During a close of ending room A: p1 creating room C (other domain) is
 * not held back by A, which no longer counts. */
static chatroom_reason chr_during_create;

static void chr_close_create(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  chatroom_who w = chr_create(CHR_RC, chrfx_pk1, "a@d9.example", 0);
  usz          slot;
  chr_close(ctx, s, code, reason);
  chr_during_create = chatroom_decide(&chr_t.rooms, &w, &slot);
}

static void test_chatroom_squat_key_domain(void) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  CHECK(
      chr_enter(CHR_S(2), chr_create(CHR_RC, chrfx_pk3, "x@d1.example", 0)) ==
      CHATROOM_R_NO_SLOTS); /* A still verifying */
  chr_t.rooms.ports.close = chr_close_create;
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chr_during_create == CHATROOM_R_NONE);
  chr_live_a();
  CHECK(
      chr_enter(CHR_S(2), chr_create(CHR_RC, chrfx_pk1, "a@d9.example", 0)) ==
      CHATROOM_R_NO_SLOTS);
  CHECK(
      chr_enter(CHR_S(2), chr_create(CHR_RC, chrfx_pk3, "x@D1.EXAMPLE", 0)) ==
      CHATROOM_R_NO_SLOTS);
  chr_init();
  chr_t.rooms.allow =
      "d2.example,531fe6068134503d2723133227c867ac8fa6c83c537e9a4"
      "4c3c5bdbdcb1fe337";
  CHECK(
      chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "a@d1.example", 0)) ==
      CHATROOM_R_UNAUTHORIZED);
  CHECK(
      chr_enter(CHR_S(1), chr_create(CHR_RB, chrfx_pk2, "b@d2.example", 0)) ==
      CHATROOM_R_NONE);
  CHECK(
      chr_enter(CHR_S(2), chr_create(CHR_RC, chrfx_pk3, "c@d3.example", 0)) ==
      CHATROOM_R_NONE);
}

static void test_chatroom_clocks_from_creation(void) {
  chr_live_a();
  chr_t.rooms.lifetime_ms = 10000;
  chr_t.rooms.alone_ms    = 1000000;
  chatgate_tick(&chr_t, 5000, CHR_T + 4);
  chr_enter(CHR_S(2), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 0));
  chatroom_verdict(&chr_t.rooms, 1, chr_t.rooms.room[1].nonce, 1);
  chr_enter(CHR_S(3), chr_join(CHR_RA, chrfx_pk1, 0));
  CHECK(chr_t.rooms.room[0].created_ms == 1000);
  chatgate_tick(&chr_t, 11000, CHR_T + 10);
  CHECK(chr_state(0) == CHATROOM_FREE && chr_state(1) == CHATROOM_LIVE);
}

/* A wired-room mode other than open / auth is refused. */
static void test_chatroom_bad_mode(void) {
  chatroom_who w = chr_create(CHR_RA, chrfx_pk1, "a@d1.example", 0);
  usz          slot;
  w.auth = -1;
  chr_init();
  CHECK(chatroom_decide(&chr_t.rooms, &w, &slot) == CHATROOM_R_UNAUTHORIZED);
}

/* A host 30313 more than now + 60 s ahead is ignored, "open" or "ended";
 * one at the bound still counts. */
static void test_chatroom_host_future_ignored(void) {
  chr_live_a();
  chatroom_host(&chr_t.rooms, &chr_t.rooms.room[0], 0, CHR_T + 1000);
  CHECK(chr_t.rooms.room[0].open_at == 0);
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 0, CHR_T + CHATROOM_HOST_SKEW_S);
  CHECK(chr_t.rooms.room[0].open_at == CHR_T + CHATROOM_HOST_SKEW_S);
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S + 1);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S);
  CHECK(chr_state(0) == CHATROOM_FREE);
}

/* An "ended" this hub accepted, dated as far ahead as allowed, is replayed
 * by a member: it does not end the room re-created with the same id at the
 * earliest moment the tombstone allows (CHATROOM_HOST_SKEW_S is shorter than
 * CHATROOM_GONE_MS). An ended dated beyond now + skew that was ignored can
 * still end such a room once the clock reaches it (server.md 5.2 residual). */
static void test_chatroom_future_ended_replay(void) {
  chr_live_a();
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chatgate_tick(
      &chr_t, 1000 + CHATROOM_GONE_MS, CHR_T + CHATROOM_GONE_MS / 1000);
  chr_live_id(CHR_RA);
  CHECK(chr_state(0) == CHATROOM_LIVE);
  chatroom_host(
      &chr_t.rooms, &chr_t.rooms.room[0], 1, CHR_T + CHATROOM_HOST_SKEW_S);
  CHECK(chr_state(0) == CHATROOM_LIVE);
}

/* The event port: create / live / leave / end with today's tail text; a 0
 * event is silent. */
static int             chr_events;
static usz             chr_ev_slot;
static const chatroom* chr_ev_room;
static char            chr_ev_what[12];
static char            chr_ev_tail[24];

static void chr_event(
    void*           ctx,
    const chatroom* r,
    usz             slot,
    const char*     what,
    const char*     tail) {
  (void)ctx;
  chr_events++;
  chr_ev_room = r;
  chr_ev_slot = slot;
  wired_span_to_cstr(chr_ev_what, sizeof chr_ev_what, wired_span_cstr(what));
  wired_span_to_cstr(chr_ev_tail, sizeof chr_ev_tail, wired_span_cstr(tail));
}

static void test_chatroom_event_port(void) {
  chr_init();
  chr_t.rooms.ports.event = chr_event;
  chr_events              = 0;
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  CHECK(chr_events == 1 && wired_cstr_eq(chr_ev_what, "create"));
  CHECK(wired_cstr_eq(chr_ev_tail, "mode=open") && chr_ev_slot == 0);
  CHECK(chr_ev_room == &chr_t.rooms.room[0]);
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
  CHECK(chr_events == 2 && wired_cstr_eq(chr_ev_what, "live"));
  CHECK(wired_cstr_eq(chr_ev_tail, "nip05=ok"));
  chr_enter(CHR_S(2), chr_join(CHR_RA, chrfx_pk1, 0));
  chatroom_detach(&chr_t.rooms, CHR_S(2));
  CHECK(chr_events == 3 && wired_cstr_eq(chr_ev_what, "leave"));
  CHECK(wired_cstr_eq(chr_ev_tail, "n=1"));
  /* a second room, in slot 1: its leave and end report slot 1 */
  chr_enter(CHR_S(3), chr_create(CHR_RB, chrfx_pk2, "bob@d2.example", 1));
  CHECK(chr_events == 4 && wired_cstr_eq(chr_ev_what, "create"));
  CHECK(chr_ev_slot == 1 && chr_ev_room == &chr_t.rooms.room[1]);
  chatroom_verdict(&chr_t.rooms, 1, chr_t.rooms.room[1].nonce, 1);
  chr_enter(CHR_S(4), chr_join(CHR_RB, chrfx_pk2, chrfx_pk3));
  chatroom_detach(&chr_t.rooms, CHR_S(4));
  CHECK(chr_events == 6 && wired_cstr_eq(chr_ev_what, "leave"));
  CHECK(chr_ev_slot == 1 && wired_cstr_eq(chr_ev_tail, "n=1"));
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[1], CHATROOM_END_HOST);
  CHECK(chr_events == 7 && wired_cstr_eq(chr_ev_what, "end"));
  CHECK(chr_ev_slot == 1 && chr_ev_room == &chr_t.rooms.room[1]);
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chr_events == 8 && wired_cstr_eq(chr_ev_what, "end"));
  CHECK(wired_cstr_eq(chr_ev_tail, "host") && chr_ev_slot == 0);
  chr_t.rooms.ports.event = 0; /* silent */
  CHECK(
      chr_enter(CHR_S(5), chr_create(CHR_RC, chrfx_pk3, "c@d3.example", 0)) ==
      CHATROOM_R_NONE);
  CHECK(chr_events == 8);
}

/* The guest rule's table: a live auth room A (host pk1) in slot 0, and the
 * room under test, B (host pk2), in slot 1 with its fields written. */
static void chr_guest_rooms(u8 state, u8 mode, u8 n) {
  chatroom* r;
  chr_init();
  r          = chr_t.rooms.room;
  r[0].state = CHATROOM_LIVE;
  r[0].auth  = 1;
  bytes_memcpy(r[0].id, CHR_RA, CHATROOM_ID_LEN);
  bytes_memcpy(r[0].host, chrfx_pk1, CHATROOM_HOST_LEN);
  r[1].state = state;
  r[1].auth  = mode;
  r[1].n     = n;
  bytes_memcpy(r[1].id, CHR_RB, CHATROOM_ID_LEN);
  bytes_memcpy(r[1].host, chrfx_pk2, CHATROOM_HOST_LEN);
}

static int chr_guest_admits;

/* One row. The asker carries a key (pk3, no member's): the rule must not
 * lean on a guest having none. */
static void chr_guest_row(u8 state, u8 mode, int own_id, int own_host, u8 n) {
  chatroom_table  before;
  chatroom_reason got;
  usz             slot = 9;
  chatroom_who    w    = chr_join(
      own_id ? CHR_RB : CHR_RC, own_host ? chrfx_pk2 : chrfx_pk3, chrfx_pk3);
  int admit = own_id && state == CHATROOM_LIVE && mode == 0 && own_host &&
              n < CHATROOM_PEOPLE;
  chr_guest_rooms(state, mode, n);
  bytes_memcpy(&before, &chr_t.rooms, sizeof before);
  got = chatroom_decide_guest(&chr_t.rooms, &w, &slot);
  CHECK(got == (admit ? CHATROOM_R_NONE : CHATROOM_R_INVALID_PATH));
  CHECK(!admit || slot == 1);
  CHECK(admit || slot == 9); /* a refusal leaves *slot alone */
  CHECK(chr_same(&before, &chr_t.rooms, sizeof before));
  chr_guest_admits += got == CHATROOM_R_NONE;
}

/* state x mode byte x asked id x asked host x members: 192 rows, admitted
 * only into a live, open room by its id and host with a seat free. */
static void test_chatroom_guest_table(void) {
  static const u8 states[] = {
      CHATROOM_FREE, CHATROOM_VERIFYING, CHATROOM_LIVE, CHATROOM_ENDING};
  static const u8 modes[]   = {0, 1, 2, 255};
  static const u8 members[] = {0, CHATROOM_PEOPLE - 1, CHATROOM_PEOPLE};
  chatroom_who    w         = chr_join(CHR_RA, chrfx_pk1, chrfx_pk3);
  chatroom_who    guest     = chr_join(CHR_RB, chrfx_pk2, 0);
  usz             slot      = 9;
  chr_guest_admits          = 0;
  for (usz i = 0; i < 192; i++) {
    chr_guest_row(
        states[i % 4], modes[i / 4 % 4], (int)(i / 16 % 2), (int)(i / 32 % 2),
        members[i / 64]);
  }
  CHECK(chr_guest_admits == 2); /* members 0 and CHATROOM_PEOPLE - 1 */
  /* slot 0's auth room, by its own id and host */
  chr_guest_rooms(CHATROOM_LIVE, 0, 0);
  CHECK(
      chatroom_decide_guest(&chr_t.rooms, &w, &slot) ==
      CHATROOM_R_INVALID_PATH);
  CHECK(slot == 9);
  /* the real guest carries no key at all */
  CHECK(chatroom_decide_guest(&chr_t.rooms, &guest, &slot) == CHATROOM_R_NONE);
  CHECK(slot == 1);
}

static void test_chatroom_guest_never_creates(void) {
  chatroom_table before;
  usz            slot = 9;
  chatroom_who   w    = chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0);
  chr_init();
  bytes_memcpy(&before, &chr_t.rooms, sizeof before);
  CHECK(
      chatroom_decide_guest(&chr_t.rooms, &w, &slot) ==
      CHATROOM_R_INVALID_PATH);
  CHECK(slot == 9 && chr_same(&before, &chr_t.rooms, sizeof before));
  /* not vacuous: the rule for a token holder would create with this w */
  CHECK(chatroom_decide(&chr_t.rooms, &w, &slot) == CHATROOM_R_NONE);
  CHECK(chatroom_find(&chr_t.rooms, w.room) == 0); /* so NONE is a create */
}

/* A room that just ended (its tombstone answers room-ended to a join with
 * a token) is only a wrong path to a guest. */
static void test_chatroom_guest_ended_is_invalid_path(void) {
  chatroom_who w    = chr_join(CHR_RA, chrfx_pk1, 0);
  usz          slot = 9;
  chr_live_a();
  chatroom_end(&chr_t.rooms, &chr_t.rooms.room[0], CHATROOM_END_HOST);
  CHECK(chatroom_decide(&chr_t.rooms, &w, &slot) == CHATROOM_R_ENDED);
  CHECK(
      chatroom_decide_guest(&chr_t.rooms, &w, &slot) ==
      CHATROOM_R_INVALID_PATH);
}

static void test_chatroom_reason_raw_codes(void) {
  char tok[24];
  CHECK(chatroom_reason_code(CHATROOM_R_INVALID_PATH) == 0x8);
  wired_span_to_cstr(
      tok, sizeof tok, chatroom_reason_token(CHATROOM_R_INVALID_PATH));
  CHECK(wired_cstr_eq(tok, "invalid-path"));
  CHECK(chatroom_reason_code(CHATROOM_R_INVALID_AUTHORITY) == 0x19);
  wired_span_to_cstr(
      tok, sizeof tok, chatroom_reason_token(CHATROOM_R_INVALID_AUTHORITY));
  CHECK(wired_cstr_eq(tok, "invalid-authority"));
}

void test_chatroom(void) {
  test_chatroom_guest_table();
  test_chatroom_guest_never_creates();
  test_chatroom_guest_ended_is_invalid_path();
  test_chatroom_reason_raw_codes();
  test_chatroom_bad_mode();
  test_chatroom_host_future_ignored();
  test_chatroom_future_ended_replay();
  test_chatroom_create_goes_live();
  test_chatroom_two_rooms();
  test_chatroom_no_free_slot();
  test_chatroom_no_such_room();
  test_chatroom_room_full();
  test_chatroom_auth_room_needs_token();
  test_chatroom_verifying_only_creator();
  test_chatroom_creator_rejoins_verifying();
  test_chatroom_nip05_fail_or_timeout();
  test_chatroom_late_verdict_ignored();
  test_chatroom_host_end();
  test_chatroom_host_end_ignores_ended_older_than_open();
  test_chatroom_lifetime();
  test_chatroom_no_resurrect();
  test_chatroom_tombstone_timing();
  test_chatroom_tombstone_all();
  test_chatroom_tombstone_ring();
  test_chatroom_alone_restarts();
  test_chatroom_empty_grace();
  test_chatroom_end_closes_members();
  test_chatroom_end_pair_no_wrap();
  test_chatroom_slot_freed_once();
  test_chatroom_aside();
  test_chatroom_aside_same_key();
  test_chatroom_no_join_while_ending();
  test_chatroom_squat_key_domain();
  test_chatroom_clocks_from_creation();
  test_chatroom_event_port();
}
