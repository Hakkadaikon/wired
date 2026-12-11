/* moqt_chat's gate: a raw-QUIC session, from its opening to its SETUP
 * (gate/chatgate.h). It has no CONNECT, so its room comes in the SETUP's
 * PATH, and it proves no identity: it may only join a live, open room as a
 * guest. Whatever depends on the path or the room is refused with the one
 * answer invalid-path, so the peer learns nothing about which rooms exist. */

#include "moqt_chat/server/gate/chatgate_impl.h"

/* The record keeps no path: chatpend_drop left it zeroed. */
void chatpend_opened_raw(chatgate* g, wired_wt_session* s, int lobby_port) {
  chatpend* p = chatpend_of(g, 0);
  if (lobby_port) {
    chatroom_refuse(&g->rooms, s, CHATROOM_R_INVALID_PATH);
    return;
  }
  if (!p) {
    chatroom_refuse(&g->rooms, s, CHATROOM_R_BUSY);
    return;
  }
  p->s         = s;
  p->opened_ms = g->rooms.now_ms;
  p->kind      = CHATPEND_RAW;
}

static int chatadmit_raw_path_ok(const wired_moqt_admit_req* rq) {
  return rq->has_path && chatpend_query_ok(rq->path);
}

/* The room and host of path, by the reader of the CONNECT :path. */
static chatroom_reason chatadmit_raw_guest(
    chatgate* g, wired_wt_session* s, wired_span path) {
  usz          slot = 0;
  chatroom_who w    = {
      .room = chatpend_query(path, "room"),
      .host = chatpend_query(path, "host")};
  chatroom_reason r = chatroom_decide_guest(&g->rooms, &w, &slot);
  if (r == CHATROOM_R_NONE) {
    chatroom_enter(&g->rooms, s, &w, slot);
  }
  return r;
}

/* AUTHORITY first: a refusal for its absence says nothing about PATH. */
static chatroom_reason chatadmit_raw_reason(
    chatgate* g, wired_wt_session* s, const wired_moqt_admit_req* rq) {
  if (!rq->has_authority) {
    return CHATROOM_R_INVALID_AUTHORITY;
  }
  return chatadmit_raw_path_ok(rq) ? chatadmit_raw_guest(g, s, rq->path)
                                   : CHATROOM_R_INVALID_PATH;
}

u32 chatadmit_raw(
    chatgate*                   g,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason) {
  return chatadmit_finish(g, s, chatadmit_raw_reason(g, s, rq), reason);
}
