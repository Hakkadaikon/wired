/* moqt_chat's TU-shared declarations: main.c (hub setup and the entry
 * point; cli/chatcfg.h parses the flags),
 * live/chatlive.c (the live-fragment staging ring behind
 * send_uni2), srv/chatsrv_relay.c (session counting, GOAWAY and relay stats),
 * srv/chatsrv_origin.c (Origin check) and srv/chatsrv_rooms.c (rooms,
 * room/chatroom.h). */
#ifndef MOQT_CHAT_H
#define MOQT_CHAT_H

#include "app/moqt/run/moqtrun.h"
#include "moqt_chat/server/cli/chatcfg.h"
#include "wired.h"

/* wired_moqt_io.send_uni2: one live fragment via the session's ring. */
i64 chat_send_uni2(wired_wt_session* s, wired_span head, wired_span body);

/* Frees every ring slot of s (its views died with the session). */
void chat_live_release(wired_wt_session* s);

/* wired_wt_on_session / on_session_close / wired_srvrun_on_step shapes;
 * ctx is the hub. */
void chat_on_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol);
void chat_on_session_close(void* ctx, wired_wt_session* s);
void chat_on_step(void* ctx, u64 now_ms);

/* cfg->goaway_uri as the GOAWAY New Session URI; dies when too long. */
void chat_goaway_setup(const char* uri);

/* One relay-stats line for hub, prefixed by label. */
void chat_log_relay_stats(const wired_moqt_hub* hub, const char* label);

/* Rooms (srv/chatsrv_rooms.c): the hub hooks and cfg's room values. */
void chat_rooms_setup(wired_moqt_hub* hub, const chatcfg* cfg);
/* cfg->lobby_port (when set) into run's aux listener with
 * CHATROOM_LOBBY_CONNS connections. */
void chat_lobby_setup(wired_srvrun_opt* run, u16 port);
/* A new session with its CONNECT :path; the session is gone. */
void chat_rooms_opened(wired_wt_session* s, wired_span path);
void chat_rooms_closed(wired_wt_session* s);
/* Room timers and the NIP-05 lookups, once per step. */
void chat_rooms_step(u64 now_ms);
/* GOAWAY to each room member with uri plus its ?room=&host=. */
void chat_rooms_goaway(const char* uri, u64 timeout_ms);
/* One line of the admission counters (with the relay-stats line). */
void chat_rooms_log(void);

/* origins (WIRED_ALLOWED_ORIGINS) set: CONNECTs whose Origin is not
 * listed get 403. */
void chat_origin_setup(wired_srvrun_opt* run, const char* origins);

#endif
