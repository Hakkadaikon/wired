/* moqt_chat's gate: admission and authorization around the room domain
 * (room/chatroom.h) -- the MoQT control types and NIP-98 live here, never
 * in room/.
 *
 * gate/chatgate.c  the layer's context: init, the tick order, the verify
 *                  budget
 * gate/chatpend.c  the CONNECT query, sessions before SETUP (SETUP
 *                  timeout), the GOAWAY URI
 * gate/chatadmit.c the NIP-98 token at SETUP -> who -> decide/enter
 * gate/chatauth.c  id claims and the three authorize hooks
 * gate/chattap.c   the Object tap: the host's 30313
 * gate/chatlobby.c the lobby (gate/chatlobby.h) */
#ifndef MOQT_CHAT_GATE_H
#define MOQT_CHAT_GATE_H

#include "app/moqt/ns/moqns.h"
#include "app/moqt/run/moqtrun.h"
#include "app/nostr/nip98/nip98.h"
#include "moqt_chat/server/room/chatroom.h"

/* A session between CONNECT and SETUP: its :path, for the token's "u".
 * A lobby session (lobby 1) stays here until closed at CHATROOM_LOBBY_MS. */
typedef struct {
  wired_wt_session* s;
  u64               opened_ms;
  u8                lobby;
  u16               path_len;
  u8                path[CHATROOM_PATH_MAX];
} chatpend;

/* The gate around one hub's rooms: pending sessions, the NIP-98 replay
 * cache and parse scratch, and the per-tick verify budget. The gate reads
 * the domain's clock (rooms.now_ms / now_s), never its own.
 * views: public_url=caller */
typedef struct {
  chatroom_table rooms;
  chatpend       pend[WIRED_MOQTRUN_MAX_SESSIONS];
  nip98_replay   replay;
  nostrev        ev;
  u8             buf[2 * CHATROOM_TOKEN_MAX];   /* nip98_check's decode */
  u8             pubhex[CHATROOM_HOST_LEN + 1]; /* ev's pubkey, hex */
  const char*    public_url;   /* scheme://authority the CONNECT went to */
  u32            verifies;     /* this tick */
  u64            lobby_opened; /* lobby sessions accepted */
} chatgate;

/* --- gate/chatgate.c --- */
void chatgate_init(chatgate* g);
/* chatroom_tick (due rooms end, then time moves), then pending-session
 * expiry, then the verify budget resets. */
void chatgate_tick(chatgate* g, u64 now_ms, u64 now_s);
/* 1 and counted when one more BIP-340 verification fits in this tick. */
int chatgate_spend_verify(chatgate* g);

/* --- gate/chatauth.c, gate/chattap.c (ctx = the gate) --- */
int chatroom_claim(chatroom_table* t, wired_wt_session* s, wired_span id);
int chatroom_authorize_ns(
    void*               ctx,
    wired_wt_session*   s,
    u64                 msg_type,
    const moqctl_ns*    ns,
    const moqctl_token* token);
int chatroom_authorize_pub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token);
int chatroom_authorize_sub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token);
void chatroom_tap(
    void*             ctx,
    wired_wt_session* s,
    wired_span        ns,
    wired_span        name,
    wired_span        payload);

/* --- gate/chatpend.c, gate/chatadmit.c --- */
/* The value of key in path's query (p 0 when absent). */
wired_span chatroom_query(wired_span path, const char* key);
chatpend*  chatroom_pend_of(chatgate* g, const wired_wt_session* s);
void       chatroom_pend_drop(chatpend* p);
/* Closes the sessions that sent no SETUP within CHATROOM_SETUP_MS, and
 * lobby sessions CHATROOM_LOBBY_MS after they opened. */
void chatroom_pend_expire(chatgate* g, u64 now_ms);
/* A new session: keeps its :path, or closes it when it names no room.
 * With lobby_port (s arrived on --lobby-port) only CHATROOM_LOBBY_PATH is
 * kept, as a lobby session. */
void chatroom_opened(
    chatgate* g, wired_wt_session* s, wired_span path, int lobby_port);
/* wired_moqt_admit_fn (ctx = the gate). */
u32 chatroom_admit(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_token* token,
    wired_span*         reason);
/* The session is gone: forget its path, detach it. */
void chatroom_closed(chatgate* g, const wired_wt_session* s);
/* The GOAWAY URI for s: uri plus ?room=&host= of its room; uri alone
 * when s is in no room. The length written. */
usz chatroom_goaway_uri(
    chatroom_table*         t,
    const wired_wt_session* s,
    const char*             uri,
    char*                   out,
    usz                     cap);

#endif
