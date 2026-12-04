/* moqt_chat's srv layer: the one server context (chatsrv) and the SDK
 * adapters around it. main.c defines the single static instance and calls
 * chatsrv_init / chatsrv_callbacks / chatsrv_log_final; the callbacks get
 * the context as ctx. Files:
 *
 * srv/chatsrv_hub.c     hub setup, the room hooks, init and the callbacks
 * srv/chatsrv_rooms.c   the gate, room ports and NIP-05 client configured
 * srv/chatsrv_session.c session open/close (counted, rooms notified)
 * srv/chatsrv_step.c    the per-step order: tick, rooms, lobby, nip05,
 *                       GOAWAY, stats
 * srv/chatsrv_goaway.c  graceful-restart GOAWAY
 * srv/chatsrv_stats.c   the relay and rooms log lines
 * srv/chatsrv_lobby.c   the lobby listener and status publisher
 * srv/chatsrv_http.c    the plain HTTP/3 answer
 * srv/chatsrv_origin.c  the Origin allow-list
 * live/chatlive.c       the live-fragment staging ring behind send_uni2 */
#ifndef MOQT_CHAT_SRV_H
#define MOQT_CHAT_SRV_H

#include "moqt_chat/server/cli/chatcfg.h"
#include "moqt_chat/server/gate/chatlobby.h"
#include "moqt_chat/server/nip05/chatnip05.h"
#include "wired.h"

/* Object cache for history (draft-ietf-moq-transport-22 3.4 fill fetch
 * streams; draft-19 10.12.3 Joining FETCH on the legacy session): chat
 * history and a video late-joiner's keyframe group are served from it. One
 * arena for every track, oldest whole group evicted first (moqcache.h), so
 * a busy screen share pushes chat history out first. */
#define CHATSRV_CACHE_BYTES (1u << 20)

/* The whole server state: hundreds of KiB (the cache arena, the NIP-05
 * client), so static storage only -- main.c defines the one instance,
 * never on the stack. The hub is embedded by value: the hot per-object
 * paths take &v->hub with no extra indirection.
 * views: goaway_uri=caller, allowed_origins=caller */
typedef struct chatsrv {
  wired_moqt_hub         hub;
  chatgate               gate;
  chatroom_nip05         nip05;
  wired_certreload_store cert_store; /* --cert/--key or self-signed */
  u8                     cache_arena[CHATSRV_CACHE_BYTES];
  /* GOAWAY URI scratch: --goaway-uri plus one member's ?room=&host=. */
  char goaway_out[WIRED_MOQTRUN_GOAWAY_URI_MAX + 1];
  /* The lobby status event, staged for wired_moqt_publish_blob. */
  u8          lobby_wire[MOQDATA_BLOB_WIRE_CAP(CHATROOM_LOBBY_EVENT_MAX)];
  u8          tap_prefix[32];   /* the encoded wired/moqt_chat namespace */
  char        wt_protocols[64]; /* the offered WT subprotocols */
  const char* goaway_uri;       /* "" when unset (cli keeps the storage) */
  const char* allowed_origins;  /* WIRED_ALLOWED_ORIGINS, 0 unset */
  u64         sessions_live, sessions_closed; /* for the relay-stats line */
  u64         stats_next_ms;                  /* next 10 s stats line */
  u64         stats_last_closed;        /* sessions_closed at the last line */
  int         goaway_sent;              /* GOAWAY goes out once per shutdown */
  u16         lobby_port;               /* 0 = no lobby listener */
  u32         lobby_open, lobby_people; /* last published */
  u8          lobby_sent;
} chatsrv;

/* --- the API main.c composes (srv/chatsrv_hub.c) --- */
/* Hub, hooks, rooms, NIP-05 and GOAWAY URI from cfg; dies when the
 * GOAWAY URI is too long. */
void chatsrv_init(chatsrv* v, const chatcfg* cfg);
/* The run's WT/step callbacks (ctx = v, SDK handlers get &v->hub), the
 * offered subprotocols, the lobby listener and the Origin check. */
void chatsrv_callbacks(chatsrv* v, wired_srvrun_opt* run);
/* The shutdown relay-stats line (srv/chatsrv_stats.c). */
void chatsrv_log_final(const chatsrv* v);

/* --- srv/chatsrv_http.c: wired_srvrun_handler.cb --- */
int chatsrv_on_request(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                content_type,
    int*                        more,
    u64*                        total_size);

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
/* port (when set) into run's aux listener with CHATROOM_LOBBY_CONNS. */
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

/* --- live/chatlive.c --- */
/* wired_moqt_io.send_uni2: one live fragment via the session's ring. */
i64 chat_send_uni2(wired_wt_session* s, wired_span head, wired_span body);
/* Frees every ring slot of s (its views died with the session). */
void chat_live_release(wired_wt_session* s);

#endif
