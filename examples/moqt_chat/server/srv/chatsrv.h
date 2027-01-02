/* moqt_chat's srv layer: the one server context (chatsrv) and the SDK
 * adapters around it. main.c defines the single static instance and calls
 * chatsrv_init / chatsrv_callbacks / chatsrv_log_final; the callbacks get
 * the context as ctx. This header is what main.c sees; the prototypes the
 * srv files share are in srv/chatsrv_impl.h. Files:
 *
 * srv/chatsrv_hub.c     hub setup, the room hooks, init and the callbacks
 * srv/chatsrv_rooms.c   the gate, room ports and NIP-05 client configured
 * srv/chatsrv_session.c session open/close (counted, rooms notified)
 * srv/chatsrv_step.c    the per-step order: tick, rooms, lobby, nip05,
 *                       GOAWAY, stats
 * srv/chatsrv_goaway.c  graceful-restart GOAWAY
 * srv/chatsrv_stats.c   the relay and rooms log lines
 * srv/chatsrv_lobby.c   the lobby listener and status publisher
 * srv/chatsrv_qmux.c    the QMux TCP listener (TLS and WebSocket)
 * srv/chatsrv_rtc.c     plain WebRTC browsers: POST /rtc, UDP, STUN answers
 * srv/chatsrv_rtcaddr.c the addresses their answers name
 * srv/chatsrv_rtclog.c  what their media went through, logged
 * srv/chatsrv_rtcport.c the calls between hub, bridge, peers and UDP port
 * srv/chatsrv_rtcio.c   the hub's io table with their sessions taken out
 * srv/chatsrv_http.c    the plain HTTP/3 answers
 * srv/chatsrv_origin.c  the Origin allow-list */
#ifndef MOQT_CHAT_SRV_H
#define MOQT_CHAT_SRV_H

#include "moqt_chat/server/cli/chatcfg.h"
#include "moqt_chat/server/gate/chatgate.h"
#include "moqt_chat/server/nip05/chatnip05.h"
#include "wired.h"

/* Object cache for history (draft-ietf-moq-transport-22 3.4 fill fetch
 * streams; draft-19 10.12.3 Joining FETCH on the legacy session): chat
 * history and a video late-joiner's keyframe group are served from it. One
 * arena for every track, oldest whole group evicted first; each track's
 * newest 32 KiB of small groups go after the rest (moqcache.h
 * MOQCACHE_KEEP_ONE): chat text stays beside video whose current groups all
 * fit with it, a large attachment does not. */
#define CHATSRV_CACHE_BYTES (2u << 20)

/* The whole server state: hundreds of KiB (the cache arena, the NIP-05
 * client), so static storage only -- main.c defines the one instance,
 * never on the stack. The hub is embedded by value: the hot per-object
 * paths take &v->hub with no extra indirection. chatsrv_init does NOT
 * zero v: cert_store is written before it (main.c's cert_setup), and the
 * lobby's "changed since last publish" state (lobby_open / lobby_people /
 * lobby_sent) relies on the instance's static zero-init -- init runs
 * once. goaway_uri is valid only after chatsrv_init.
 * views: goaway_uri=caller, allowed_origins=caller */
typedef struct chatsrv {
  wired_moqt_hub         hub;
  chatgate               gate;
  chatnip05              nip05;
  wired_certreload_store cert_store; /* --cert/--key or self-signed */
  u8                     cache_arena[CHATSRV_CACHE_BYTES];
  /* GOAWAY URI scratch: --goaway-uri plus one member's ?room=&host=. */
  char goaway_out[WIRED_MOQTRUN_GOAWAY_URI_MAX + 1];
  /* The lobby status event, staged for wired_moqt_publish_blob. */
  u8 lobby_wire[MOQDATA_BLOB_WIRE_CAP(CHATLOBBY_EVENT_MAX)];
  u8 tap_prefix[32]; /* the encoded wired/moqt_chat namespace */
  /* The offered WT subprotocols, also the raw-QUIC ALPN list. */
  char wt_protocols[64];
  /* The TCP ALPN list run.qmux_alpns views ("moqt-23qx moqt-22qx
   * moqt-19qx moqt-18qx", 39 bytes; room for later drafts). */
  char qmux_alpns[64];
  /* The host:port a raw-QUIC SETUP's AUTHORITY must name: the ctx of
   * hub.raw_policy.accept_authority. */
  wired_moquri_authority raw_authority;
  const char*            goaway_uri; /* "" when unset (cli keeps the storage) */
  const char*            allowed_origins; /* WIRED_ALLOWED_ORIGINS, 0 unset */
  u64 sessions_live, sessions_closed;     /* for the relay-stats line */
  u64 stats_next_ms;                      /* next 10 s stats line */
  u64 stats_last_closed;                  /* sessions_closed at the last line */
  int goaway_sent;              /* GOAWAY goes out once per shutdown */
  u16 lobby_port;               /* 0 = no lobby listener */
  u32 lobby_open, lobby_people; /* last published */
  u8  lobby_sent;
} chatsrv;

/* --- the API main.c composes (srv/chatsrv_hub.c) --- */
/* Hub, hooks, rooms, NIP-05 and GOAWAY URI from cfg; dies when the
 * GOAWAY URI is too long. */
void chatsrv_init(chatsrv* v, const chatcfg* cfg);
/* The run's WT/step callbacks (ctx = v, SDK handlers get &v->hub), the
 * offered subprotocols, the lobby listener and the Origin check. */
void chatsrv_callbacks(chatsrv* v, wired_srvrun_opt* run);
/* --qmux-port (when set) as the run's TCP side: the moqt-NNqx ALPNs in
 * v's storage and the WebSocket path (srv/chatsrv_qmux.c). */
void chatsrv_qmux_setup(chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg);
/* --webrtc and --webrtc-stun (when set), after chatsrv_callbacks: wraps the
 * hub's io and the run's step, takes the run's UDP hook and POST path
 * (srv/chatsrv_rtc.c). */
void chatsrv_rtc_setup(chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg);
/* The raw-QUIC ALPN list: the hub's protocol list chatsrv_callbacks
 * wrote. */
const char* chatsrv_raw_alpns(const chatsrv* v);
/* The shutdown relay-stats line (srv/chatsrv_stats.c). */
void chatsrv_log_final(const chatsrv* v);

/* --- srv/chatsrv_http.c: wired_srvrun_handler.http, ctx = the chatsrv --- */
int chatsrv_on_http(void* ctx, wired_http_exchange* x);

#endif
