#ifndef CHAT_FIXTURE_H
#define CHAT_FIXTURE_H
/* moqt_chat's shared test fixture: the example server's sources compiled
 * into this TU (they are not SDK sources, so run.c does not list them),
 * the signed fixtures (chatroom_fixtures.h), one chatgate instance and
 * the close/ask recorders. Included once per TU -- the per-layer test
 * files (chatroom_test.c, chatgate_test.c, chatnip05_test.c,
 * chatsrv_test.c) all include it and the guard keeps one definition. */
// clang-format off
#include "../../examples/moqt_chat/server/room/chatroom.c"
#include "../../examples/moqt_chat/server/room/chatroom_rules.c"
#include "../../examples/moqt_chat/server/room/chatroom_guest.c"
#include "../../examples/moqt_chat/server/room/chatroom_enter.c"
#include "../../examples/moqt_chat/server/room/chatroom_life.c"
#include "../../examples/moqt_chat/server/room/chatroom_pair.c"
#include "../../examples/moqt_chat/server/room/chatroom_aside.c"
#include "../../examples/moqt_chat/server/gate/chatgate.c"
#include "../../examples/moqt_chat/server/gate/chatauth.c"
#include "../../examples/moqt_chat/server/gate/chattap.c"
#include "../../examples/moqt_chat/server/gate/chatpend.c"
#include "../../examples/moqt_chat/server/gate/chatadmit.c"
#include "../../examples/moqt_chat/server/gate/chatadmit_raw.c"
#include "../../examples/moqt_chat/server/gate/chatlobby.c"
#include "../../examples/moqt_chat/server/cli/chatcfg_lobby.c"
#include "../../examples/moqt_chat/server/cli/chatcfg_qmux.c"
#include "../../examples/moqt_chat/server/nip05/chatnip05.c"
#include "../../examples/moqt_chat/server/cli/chatcfg_nip05.c"
#include "../../examples/moqt_chat/server/cli/chatcfg.c"
#include "../../examples/moqt_chat/server/cli/chatcfg_raw.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_rooms.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_lobby.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_qmux.c"
#include "../../examples/moqt_chat/server/live/chatlive.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_goaway.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_stats.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_origin.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_step.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_session.c"
#include "../../examples/moqt_chat/server/srv/chatsrv_hub.c"
// clang-format on
#include "app/https/client/https_impl.h"
#include "chatroom_fixtures.h"
#include "common/bytes/util/be.h"
#include "test.h"
#include "test_sys.h"
#include "transport/io/socket/io/udp.h"

#define CHR_T 1732400000ULL /* the fixtures' created_at */
#define CHR_RA "AAAAAAAAAAAAAAAAAAAAAA"
#define CHR_RB "BBBBBBBBBBBBBBBBBBBBBA"
#define CHR_RC "CCCCCCCCCCCCCCCCCCCCCA"
#define CHR_K4 \
  "4444444444444444444444444444444444444444444444444444444444444444"

static chatgate chr_t;
static u64      chr_sess[WIRED_MOQTRUN_MAX_SESSIONS + 8];
#define CHR_S(i) ((wired_wt_session*)&chr_sess[i])

/* close / ask recorders */
static int               chr_closes;
static wired_wt_session* chr_close_s;
static u32               chr_close_code;
static char              chr_close_why[32];
static int               chr_asks;
static usz               chr_ask_slot;
static u64               chr_ask_nonce;
static char              chr_ask_nip05[64];

static void chr_close(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  (void)ctx;
  chr_closes++;
  chr_close_s    = s;
  chr_close_code = code;
  wired_span_to_cstr(chr_close_why, sizeof chr_close_why, reason);
}

static void chr_ask(
    void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey) {
  (void)ctx;
  (void)pubkey;
  chr_asks++;
  chr_ask_slot  = slot;
  chr_ask_nonce = nonce;
  wired_span_to_cstr(chr_ask_nip05, sizeof chr_ask_nip05, nip05);
}

static void chr_init(void) {
  chatgate_init(&chr_t);
  chr_t.rooms.ports.close = chr_close;
  chr_t.rooms.ports.ask   = chr_ask;
  chr_t.public_url        = "https://hub.example";
  chatgate_tick(&chr_t, 1000, CHR_T);
  chr_closes = chr_asks = 0;
}

static chatroom_who chr_join(
    const char* room, const char* host, const char* pk) {
  return (chatroom_who){
      .room   = wired_span_cstr(room),
      .host   = wired_span_cstr(host),
      .pubkey = wired_span_cstr(pk ? pk : "")};
}

static chatroom_who chr_create(
    const char* room, const char* pk, const char* nip05, int auth) {
  chatroom_who w = chr_join(room, pk, pk);
  w.nip05        = wired_span_cstr(nip05);
  w.create       = 1;
  w.auth         = auth;
  return w;
}

/* decide + enter; the reason. */
static chatroom_reason chr_enter(wired_wt_session* s, chatroom_who w) {
  usz             slot = 0;
  chatroom_reason r    = chatroom_decide(&chr_t.rooms, &w, &slot);
  if (r == CHATROOM_R_NONE) {
    chatroom_enter(&chr_t.rooms, s, &w, slot);
  }
  return r;
}

/* p1's open room A in slot 0, live, s1 its creator. */
static void chr_live_a(void) {
  chr_init();
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", 0));
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 1);
}

static int chr_state(usz slot) { return chr_t.rooms.room[slot].state; }

/* a[0..n) == b[0..n) */
static int chr_same(const void* a, const void* b, usz n) {
  return bytes_span_eq(
      wired_span_of((const u8*)a, n), wired_span_of((const u8*)b, n));
}

/* Fills every slot with rooms of distinct keys and domains. */
static void chr_fill(void) {
  static const char* const pk[] = {chrfx_pk1, chrfx_pk2, chrfx_pk3};
  static const char* const id[] = {CHR_RA, CHR_RB, CHR_RC};
  static const char* const n5[] = {"a@d1.x", "b@d2.x", "c@d3.x"};
  chr_init();
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    chr_enter(CHR_S(i + 1), chr_create(id[i], pk[i], n5[i], 0));
  }
}

#endif
