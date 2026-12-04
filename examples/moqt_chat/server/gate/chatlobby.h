/* moqt_chat rooms: the lobby (gate/chatlobby.c; the track rule in
 * gate/chatauth.c, the --lobby-port flag in cli/chatcfg_lobby.c). A session on
 * the lobby port asks CHATROOM_LOBBY_PATH, may subscribe to the status
 * track only, and is closed CHATROOM_LOBBY_MS after it opened. */
#ifndef MOQT_CHAT_ROOM_LOBBY_H
#define MOQT_CHAT_ROOM_LOBBY_H

#include "moqt_chat/server/room/chatroom.h"

/* The lobby: a nostr-shaped (kind 20312) status event published on a
 * fixed track so a page outside any room can show hub occupancy. */
#define CHATROOM_LOBBY_KIND 20312
#define CHATROOM_LOBBY_ALIAS 1000
#define CHATROOM_LOBBY_MS 10000
#define CHATROOM_LOBBY_CONNS 4
#define CHATROOM_LOBBY_PATH "/?lobby=1"
#define CHATROOM_LOBBY_NS "lobby"
#define CHATROOM_LOBBY_TRACK "status"
#define CHATROOM_LOBBY_EVENT_MAX 192

/* Rooms open (verifying or live) and their people, across every slot. */
void chatroom_stats(const chatroom_table* t, u32* open, u32* people);
/* The lobby's kind-20312 status event body; 0 when it does not fit cap. */
usz chatroom_lobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s);
/* 1 and stores (open, people) when first called or they differ from the
 * last stored values. */
int chatroom_lobby_changed(chatroom_table* t, u32 open, u32 people);
/* path is exactly CHATROOM_LOBBY_PATH. */
int chatroom_lobby_path(wired_span path);
/* 1 when s is a pending lobby session. */
int chatroom_lobby_of(chatroom_table* t, const wired_wt_session* s);
/* Appends " lobby=<opened> lobby_busy=<busy>" to line at n; the new length. */
usz chatroom_lobby_log(char* line, usz cap, usz n, u64 opened, u64 busy);

/* --- gate/chatauth.c --- */
/* name is wired/moqt_chat/lobby "status", the one track a lobby session
 * may subscribe to. */
int chatroom_lobby_track(const moqctl_ftn* name);

#endif
