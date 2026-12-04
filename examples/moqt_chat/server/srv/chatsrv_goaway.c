/* Graceful restart (draft-ietf-moq-transport-22 6.6.1 / 9.2): on SIGTERM
 * the SDK stops accepting connections and drains for about 5 s
 * (srvrun SRVRUN_DRAIN_MS) before it closes what is left. Within that
 * window every MOQT session is sent GOAWAY -- New Session URI from
 * WIRED_GOAWAY_URI, empty (reconnect to the same URI) when unset -- so
 * clients move to the next hub themselves; a session still open after
 * CHATSRV_GOAWAY_TIMEOUT_MS is closed by the hub (wired_moqt_goaway). */

#include "moqt_chat/server/srv/chatsrv_impl.h"

#define CHATSRV_GOAWAY_TIMEOUT_MS 2000

void chatsrv_goaway_init(chatsrv* v, const char* uri) {
  v->goaway_uri = uri;
  /* room members get ?room=&host= appended (chatpend_goaway_uri) */
  if (wired_cstr_len(uri) >
      WIRED_MOQTRUN_GOAWAY_URI_MAX - CHATPEND_GOAWAY_EXTRA) {
    wired_die(
        "WIRED_GOAWAY_URI: longer than 8094 bytes (8192 less ?room=&host=)\n");
  }
}

static void chatsrv_goaway_room(chatsrv* v, const chatroom* r) {
  for (usz k = 0; k < r->n; k++) {
    usz n = chatpend_goaway_uri(
        &v->gate.rooms, r->m[k].s, v->goaway_uri, v->goaway_out,
        sizeof v->goaway_out);
    wired_moqt_goaway_session(
        &v->hub, r->m[k].s, wired_span_of((const u8*)v->goaway_out, n),
        CHATSRV_GOAWAY_TIMEOUT_MS);
  }
}

/* --goaway-uri keeps each member's ?room=&host= (the frontend reconnects
 * to the URI as given); an empty URI already means "the same URL". */
static void chatsrv_goaway_rooms(chatsrv* v) {
  if (!*v->goaway_uri) {
    return;
  }
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    chatsrv_goaway_room(v, &v->gate.rooms.room[i]);
  }
}

/* Sends GOAWAY once, at the first step after a shutdown was requested.
 * ponytail: during the drain the SDK steps (and so calls on_step) only
 * when a datagram arrives; live clients ACK and send audio, so it does. */
void chatsrv_goaway_step(chatsrv* v) {
  if (v->goaway_sent || !*wired_srvrun_shutdown_word()) {
    return;
  }
  v->goaway_sent = 1;
  chatsrv_goaway_rooms(v);
  wired_moqt_goaway(
      &v->hub, wired_span_cstr(v->goaway_uri), CHATSRV_GOAWAY_TIMEOUT_MS);
  wired_log_str("moqt: shutdown requested, GOAWAY sent\n");
}
