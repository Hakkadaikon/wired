/* moqt_chat rooms, between the room's own files: the helpers no other
 * layer calls. Included only by the room's own .c files (and the tests),
 * never by another layer -- the public surface is room/chatroom.h. */
#ifndef MOQT_CHAT_ROOM_IMPL_H
#define MOQT_CHAT_ROOM_IMPL_H

#include "moqt_chat/server/room/chatroom.h"

/* --- room/chatroom.c --- */
/* r admits and counts against its creator: verifying or live. */
int chatroom_open(const chatroom* r);
/* The first free slot, WIRED_MOQT_CHAT_MAX_ROOMS when none. */
usz chatroom_free_slot(const chatroom_table* t);

/* --- room/chatroom_rules.c --- */
/* The non-free room named id, 0 when none. */
const chatroom* chatroom_find(const chatroom_table* t, wired_span id);
/* Whether w may join the existing room r. */
chatroom_reason chatroom_join_rule(const chatroom* r, const chatroom_who* w);

/* --- room/chatroom_enter.c --- */
/* m leaves r's seats, nothing else (the last member fills its seat). */
void chatroom_drop(chatroom* r, chatroom_member* m);
/* Reports "leave" with how many people r has left. */
void chatroom_log_leave(const chatroom_table* t, const chatroom* r);
/* Closes every member with why's reason, then frees the slot. */
void chatroom_end(chatroom_table* t, chatroom* r, chatroom_end_why why);

/* --- room/chatroom_pair.c --- */
/* How many of r's members hold token key pk. */
usz chatroom_key_count(const chatroom* r, wired_span pk);
/* The index of r's retired member of key pk, r->n when none. */
usz chatroom_retired_index(const chatroom* r, wired_span pk);
/* Whether a session of key pk, which k members of r already hold, may
 * take the overlap seat. */
chatroom_reason chatroom_overlap(const chatroom* r, usz k, wired_span pk);
/* A newcomer of key pk replaces the key's retired session, if any. */
void chatroom_evict_retired(chatroom_table* t, chatroom* r, wired_span pk);
/* m, whose twin is o, leaves r silently; a retired o is closed
 * "replaced". */
void chatroom_leave_pair(
    chatroom_table* t, chatroom* r, chatroom_member* m, chatroom_member* o);

/* --- room/chatroom_life.c --- */
/* Notes r's id as just ended, if r reached live. */
void chatroom_note_gone(chatroom_table* t, const chatroom* r);
/* 1 when id ended less than CHATROOM_GONE_MS ago. */
int chatroom_recently_gone(const chatroom_table* t, wired_span id);

#endif
