/* moqt_chat's gate: admission and authorization around the room domain
 * (room/chatroom.h) -- the MoQT control types and NIP-98 live here, never
 * in room/. This is the gate's one public header; helpers shared between
 * the gate's own files are in gate/chatgate_impl.h.
 *
 * gate/chatgate.c  the layer's context: init, the tick order, the verify
 *                  budget
 * gate/chatpend.c  the CONNECT query, session kinds, sessions before
 *                  SETUP (the kind table's timeouts), the GOAWAY URI
 * gate/chatadmit.c the NIP-98 token at SETUP -> who -> decide/enter
 * gate/chatauth.c  id claims and the three authorize hooks
 * gate/chattap.c   the Object tap: the host's 30313
 * gate/chatlobby.c the lobby's status event, path and log fields */
#ifndef MOQT_CHAT_GATE_H
#define MOQT_CHAT_GATE_H

#include "app/moqt/ns/moqns.h"
#include "app/moqt/run/moqtrun.h"
#include "app/nostr/nip98/nip98.h"
#include "moqt_chat/server/room/chatroom.h"

#define CHATPEND_PATH_MAX 256   /* :path with ?room=<22>&host=<64>: ~100 */
#define CHATPEND_SETUP_MS 5000  /* a session must send SETUP by then */
#define CHATGATE_TOKEN_MAX 1024 /* the frontend's TOKEN_MAX_BYTES */
/* BIP-340 verifications per tick (CPU DoS on the one loop thread). */
#define CHATGATE_VERIFY_CAP 8
/* What chatpend_goaway_uri adds to --goaway-uri: ?room=<22>&host=<64>. */
#define CHATPEND_GOAWAY_EXTRA (6 + CHATROOM_ID_LEN + 6 + CHATROOM_HOST_LEN)

/* The lobby: a nostr-shaped (kind 20312) status event published on a
 * fixed track so a page outside any room can show hub occupancy
 * (gate/chatlobby.c; the track rule in gate/chatauth.c, the --lobby-port
 * flag in cli/chatcfg_lobby.c). A session on the lobby port asks
 * CHATLOBBY_PATH, may subscribe to the status track only, and is closed
 * CHATLOBBY_MS after it opened. */
#define CHATLOBBY_KIND 20312
#define CHATLOBBY_ALIAS 1000
#define CHATLOBBY_MS 10000
#define CHATLOBBY_CONNS 4
#define CHATLOBBY_PATH "/?lobby=1"
#define CHATLOBBY_NS "lobby"
#define CHATLOBBY_TRACK "status"
#define CHATLOBBY_EVENT_MAX 192

/* What a pending session is, from its CONNECT path and port. The kind
 * indexes chatpend.c's rule table: how long it may stay pending and how
 * its timeout closes. */
typedef enum { CHATPEND_NONE = 0, CHATPEND_ROOM, CHATPEND_LOBBY } chatpend_kind;

/* A session between CONNECT and SETUP: its :path, for the token's "u".
 * A lobby session (CHATPEND_LOBBY) stays here until closed at
 * CHATLOBBY_MS. */
typedef struct {
  wired_wt_session* s;
  u64               opened_ms;
  u8                kind; /* chatpend_kind */
  u16               path_len;
  u8                path[CHATPEND_PATH_MAX];
} chatpend;

/* The gate around one hub's rooms: pending sessions, the NIP-98 replay
 * cache and parse scratch, and the per-tick verify budget. The gate reads
 * the domain's clock (rooms.now_ms / now_s), never its own. rooms is the
 * first member, so &g->rooms would work as a hook ctx by accident: the
 * hooks (chatadmit_session, chatauth_authorize_*, chattap_tap) take the
 * whole chatgate -- register them with the gate, never with its rooms.
 * views: public_url=caller */
typedef struct {
  chatroom_table rooms;
  chatpend       pend[WIRED_MOQTRUN_MAX_SESSIONS];
  nip98_replay   replay;
  nostrev        ev;
  u8             buf[2 * CHATGATE_TOKEN_MAX];   /* nip98_check's decode */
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

/* --- gate/chatpend.c --- */
/* A new session: keeps its :path, or closes it when it names no room.
 * With lobby_port (s arrived on --lobby-port) only CHATLOBBY_PATH is
 * kept, as a lobby session. */
void chatpend_opened(
    chatgate* g, wired_wt_session* s, wired_span path, int lobby_port);
/* The session is gone: forget its path, detach it. */
void chatpend_closed(chatgate* g, const wired_wt_session* s);
/* s's pending kind; CHATPEND_NONE when s is not pending. */
chatpend_kind chatpend_kind_of(chatgate* g, const wired_wt_session* s);
/* The GOAWAY URI for s: uri plus ?room=&host= of its room; uri alone
 * when s is in no room. The length written. */
usz chatpend_goaway_uri(
    chatroom_table*         t,
    const wired_wt_session* s,
    const char*             uri,
    char*                   out,
    usz                     cap);

/* --- gate/chatadmit.c --- */
/* wired_moqt_admit_fn (ctx = the gate). */
u32 chatadmit_session(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_token* token,
    wired_span*         reason);

/* --- gate/chatauth.c (ctx = the gate) --- */
int chatauth_claim(chatroom_table* t, wired_wt_session* s, wired_span id);
int chatauth_authorize_ns(
    void*               ctx,
    wired_wt_session*   s,
    u64                 msg_type,
    const moqctl_ns*    ns,
    const moqctl_token* token);
int chatauth_authorize_pub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token);
int chatauth_authorize_sub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token);

/* --- gate/chattap.c (ctx = the gate) --- */
void chattap_tap(
    void*             ctx,
    wired_wt_session* s,
    wired_span        ns,
    wired_span        name,
    wired_span        payload);

/* --- gate/chatlobby.c (pure) --- */
/* The lobby's kind-20312 status event body; 0 when it does not fit cap. */
usz chatlobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s);
/* path is exactly CHATLOBBY_PATH. */
int chatlobby_path(wired_span path);
/* Appends " lobby=<opened> lobby_busy=<busy>" to line at n; the new
 * length. */
usz chatlobby_log(char* line, usz cap, usz n, u64 opened, u64 busy);

#endif
