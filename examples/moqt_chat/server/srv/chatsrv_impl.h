/* moqt_chat's srv layer, between its own files: the prototypes main.c
 * never calls. Included only by the srv layer's own .c files (and the
 * tests) -- the public surface is srv/chatsrv.h. */
#ifndef MOQT_CHAT_SRV_IMPL_H
#define MOQT_CHAT_SRV_IMPL_H

#include "moqt_chat/server/srv/chatsrv.h"

/* --- srv/chatsrv_session.c, srv/chatsrv_step.c (ctx = the chatsrv) --- */
void chatsrv_on_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol);
void chatsrv_on_session_close(void* ctx, wired_wt_session* s);
void chatsrv_on_step(void* ctx, u64 now_ms);

/* --- srv/chatsrv_rooms.c --- */
/* The gate (rooms inside) and NIP-05 client configured from cfg; the
 * room ports' adapters, ctx = the chatsrv. */
void chatsrv_rooms_setup(chatsrv* v, const chatcfg* cfg);

/* --- srv/chatsrv_goaway.c --- */
/* cfg->goaway_uri as the GOAWAY New Session URI; dies when too long. */
void chatsrv_goaway_init(chatsrv* v, const char* uri);
/* Sends GOAWAY once, at the first step after a shutdown was requested. */
void chatsrv_goaway_step(chatsrv* v);

/* --- srv/chatsrv_stats.c --- */
/* One relay-stats line, prefixed by label. */
void chatsrv_log_stats(const chatsrv* v, const char* label);
/* One line of the admission counters (with the relay-stats line). */
void chatsrv_log_rooms(const chatsrv* v);
/* The 10 s stats pair (relay line, then rooms line) when due and moved. */
void chatsrv_stats_step(chatsrv* v, u64 now_ms);

/* --- srv/chatsrv_lobby.c --- */
/* port (when set) into run's aux listener with CHATLOBBY_CONNS. */
void chatsrv_lobby_setup(wired_srvrun_opt* run, u16 port);
/* 1 and stores (open, people) when first called or they differ from the
 * last stored values. */
int chatsrv_lobby_changed(chatsrv* v, u32 open, u32 people);
/* Re-publishes the lobby status event when the counts changed. */
void chatsrv_lobby_publish(chatsrv* v, u64 now_s);

/* --- srv/chatsrv_origin.c --- */
/* origins (cli's WIRED_ALLOWED_ORIGINS) set: CONNECTs whose Origin is
 * not listed get 403. */
void chatsrv_origin_setup(wired_srvrun_opt* run, const char* origins);

#endif
