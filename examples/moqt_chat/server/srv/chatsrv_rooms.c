/* moqt_chat's rooms in the server (room/chatroom.h): the parsed config
 * applied (cli/chatcfg.h -- --public-url, --room-*, --nip05-*) to the
 * chatsrv's room table and NIP-05 client. --public-url is required: the
 * NIP-98 "u" needs the scheme and authority the hub never sees. */

#include "moqt_chat/server/srv/chatsrv.h"

static void chatsrv_room_close(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  wired_moqt_close((wired_moqt_hub*)ctx, s, code, reason);
}

/* A --room-* duration when given, else the table's chatroom_init default. */
static u64 chatsrv_room_ms(u64 given_ms, u64 def_ms) {
  return given_ms ? given_ms : def_ms;
}

static void chatsrv_room_apply(chatsrv* v, const chatcfg* cfg) {
  v->rooms.lifetime_ms =
      chatsrv_room_ms(cfg->lifetime_ms, v->rooms.lifetime_ms);
  v->rooms.alone_ms       = chatsrv_room_ms(cfg->alone_ms, v->rooms.alone_ms);
  v->rooms.empty_ms       = chatsrv_room_ms(cfg->empty_ms, v->rooms.empty_ms);
  v->rooms.allow          = cfg->room_allow;
  v->nip05.opt            = cfg->nip05;
  v->nip05.opt.timeout_ms = CHATROOM_NIP05_TIMEOUT_MS;
}

void chatsrv_rooms_setup(chatsrv* v, const chatcfg* cfg) {
  chatroom_init(&v->rooms);
  /* cfg->public_url points into the initial stack (cli validated and
   * trimmed it in place), so the view outlives the run. */
  v->rooms.public_url = cfg->public_url;
  v->rooms.log        = 1;
  v->rooms.close      = chatsrv_room_close;
  v->rooms.close_ctx  = &v->hub;
  v->rooms.ask        = chatroom_nip05_ask;
  v->rooms.ask_ctx    = &v->nip05;
  chatsrv_room_apply(v, cfg);
  wired_log_str("moqt rooms: on\n");
}
