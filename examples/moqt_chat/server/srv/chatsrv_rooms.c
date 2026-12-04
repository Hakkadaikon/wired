/* moqt_chat's rooms in the server (gate/chatgate.h): the parsed config
 * applied (cli/chatcfg.h -- --public-url, --room-*, --nip05-*) to the
 * chatsrv's gate and NIP-05 client, and the room ports' adapters (one
 * ctx: the chatsrv). --public-url is required: the NIP-98 "u" needs the
 * scheme and authority the hub never sees. */

#include "moqt_chat/server/srv/chatsrv.h"

static void chatsrv_room_close(
    void* ctx, wired_wt_session* s, u32 code, wired_span reason) {
  wired_moqt_close(&((chatsrv*)ctx)->hub, s, code, reason);
}

static void chatsrv_room_ask(
    void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey) {
  chatroom_nip05_ask(&((chatsrv*)ctx)->nip05, slot, nonce, nip05, pubkey);
}

/* The event port: the same line chatroom_log printed before the split. */
static void chatsrv_room_event(
    void*           ctx,
    const chatroom* r,
    usz             slot,
    const char*     what,
    const char*     tail) {
  char line[96];
  char id[7];
  (void)ctx;
  wired_span_to_cstr(id, sizeof id, wired_span_of(r->id, CHATROOM_ID_LEN));
  wired_snprintf(
      line, sizeof line, "moqt room: %s %s slot=%llu %s\n", what, id, (u64)slot,
      tail);
  wired_log_str(line);
}

/* A --room-* duration when given, else the table's chatroom_init default. */
static u64 chatsrv_room_ms(u64 given_ms, u64 def_ms) {
  return given_ms ? given_ms : def_ms;
}

static void chatsrv_room_apply(chatsrv* v, const chatcfg* cfg) {
  chatroom_table* t       = &v->gate.rooms;
  t->lifetime_ms          = chatsrv_room_ms(cfg->lifetime_ms, t->lifetime_ms);
  t->alone_ms             = chatsrv_room_ms(cfg->alone_ms, t->alone_ms);
  t->empty_ms             = chatsrv_room_ms(cfg->empty_ms, t->empty_ms);
  t->allow                = cfg->room_allow;
  v->nip05.opt            = cfg->nip05;
  v->nip05.opt.timeout_ms = CHATROOM_NIP05_TIMEOUT_MS;
}

void chatsrv_rooms_setup(chatsrv* v, const chatcfg* cfg) {
  chatgate_init(&v->gate);
  /* cfg->public_url points into the initial stack (cli validated and
   * trimmed it in place), so the view outlives the run. */
  v->gate.public_url        = cfg->public_url;
  v->gate.rooms.ports.close = chatsrv_room_close;
  v->gate.rooms.ports.ask   = chatsrv_room_ask;
  v->gate.rooms.ports.event = chatsrv_room_event;
  v->gate.rooms.ports.ctx   = v;
  chatsrv_room_apply(v, cfg);
  wired_log_str("moqt rooms: on\n");
}
