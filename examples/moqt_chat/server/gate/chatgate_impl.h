/* moqt_chat's gate, between its own files: the pending-session lookups
 * and the verify budget. Included only by the gate's own .c files (and
 * the tests), never by another layer -- the public surface is
 * gate/chatgate.h. */
#ifndef MOQT_CHAT_GATE_IMPL_H
#define MOQT_CHAT_GATE_IMPL_H

#include "moqt_chat/server/gate/chatgate.h"

/* --- gate/chatpend.c --- */
/* The value of key in path's query (p 0 when absent). */
wired_span chatpend_query(wired_span path, const char* key);
chatpend*  chatpend_of(chatgate* g, const wired_wt_session* s);
void       chatpend_drop(chatpend* p);
/* s's pending kind; CHATPEND_NONE when s is not pending. */
chatpend_kind chatpend_kind_of(chatgate* g, const wired_wt_session* s);
/* Closes every pending session past its kind's timeout: a room session
 * CHATPEND_SETUP_MS after it opened, a lobby session CHATLOBBY_MS. */
void chatpend_expire(chatgate* g, u64 now_ms);

/* --- gate/chatgate.c --- */
/* 1 and counted when one more BIP-340 verification fits in this tick. */
int chatgate_spend_verify(chatgate* g);

/* --- gate/chatlobby.c --- */
/* path is exactly CHATLOBBY_PATH. */
int chatlobby_path(wired_span path);

#endif
