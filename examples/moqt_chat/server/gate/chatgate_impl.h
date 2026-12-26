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
/* ?room=<22 base64url>&host=<64 lowercase hex>, within CHATPEND_PATH_MAX. */
int       chatpend_query_ok(wired_span path);
chatpend* chatpend_of(chatgate* g, const wired_wt_session* s);
void      chatpend_drop(chatpend* p);
/* s's pending kind; CHATPEND_NONE when s is not pending. */
chatpend_kind chatpend_kind_of(chatgate* g, const wired_wt_session* s);
/* Closes every pending session past its kind's timeout: a room or raw
 * session CHATPEND_SETUP_MS after it opened, a lobby session CHATLOBBY_MS. */
void chatpend_expire(chatgate* g, u64 now_ms);

/* --- gate/chatadmit.c --- */
/* The admission tail both kinds share: drops s's pending record, counts
 * refused[r], sets *reason, closes s through the close port unless r is
 * CHATROOM_R_NONE; returns chatroom_reason_code(r). */
u32 chatadmit_finish(
    chatgate* g, wired_wt_session* s, chatroom_reason r, wired_span* reason);

/* --- gate/chatadmit_raw.c --- */
/* A raw session's SETUP. Precondition: s holds a CHATPEND_RAW pending
 * record -- the only caller is chatadmit.c's kind table, which looked it
 * up. AUTHORITY must be present (else
 * CHATROOM_R_INVALID_AUTHORITY; a present one was already matched by the
 * hub's raw_policy); then PATH must be present and pass
 * chatpend_query_ok; its room/host go to chatroom_decide_guest; NONE
 * enters the room. The token is not read. */
u32 chatadmit_raw(
    chatgate*                   g,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason);

/* --- gate/chatgate.c --- */
/* 1 and counted when one more BIP-340 verification fits in the budget. */
int chatgate_spend_verify(chatgate* g);

/* --- gate/chatlobby.c --- */
/* path is exactly CHATLOBBY_PATH. */
int chatlobby_path(wired_span path);

#endif
