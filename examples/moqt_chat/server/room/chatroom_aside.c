/* moqt_chat rooms: a member set aside while the gate judges the one that
 * would take its place (room/chatroom.h). Its seat and id are free for that
 * long, so the newcomer is judged once, as if the member had left. */

#include "moqt_chat/server/room/chatroom_impl.h"

/* Whether m's key has another session in r: one person, two seats. */
static u8 chatroom_aside_dup(chatroom* r, const chatroom_member* m) {
  return chatroom_twin(r, m) != 0;
}

void chatroom_aside(chatroom_table* t, const wired_wt_session* s) {
  chatroom_held*   h = &t->held;
  chatroom_member* m = chatroom_member_of(t, s, &h->r);
  if (!m) {
    return;
  }
  h->m        = *m;
  h->since_ms = h->r->since_ms;
  h->r->dup   = (u8)(h->r->dup - chatroom_aside_dup(h->r, m));
  chatroom_drop(h->r, m);
}

/* The newcomer has left again: its seat, if it had one, is free. */
static void chatroom_aside_back(chatroom* r, const chatroom_held* h) {
  r->dup      = (u8)(r->dup + chatroom_aside_dup(r, &h->m));
  r->m[r->n]  = h->m;
  r->n        = (u8)(r->n + 1);
  r->since_ms = h->since_ms;
}

/* A retired twin left alone could never publish again, so it goes too. */
static void chatroom_aside_twin(chatroom_table* t, chatroom_held* h) {
  wired_span pk = wired_span_of(h->m.pk, CHATROOM_HOST_LEN);
  if (chatroom_key_count(h->r, pk) == 1) {
    chatroom_evict_retired(t, h->r, pk);
  }
}

static void chatroom_aside_gone(chatroom_table* t, chatroom_held* h) {
  if (chatroom_aside_dup(h->r, &h->m)) {
    chatroom_aside_twin(t, h);
    return;
  }
  h->r->since_ms = t->now_ms;
  chatroom_log_leave(t, h->r);
}

void chatroom_settle(chatroom_table* t, int gone) {
  chatroom_held h = t->held;
  t->held.r       = 0;
  if (!h.r) {
    return;
  }
  if (gone) {
    chatroom_aside_gone(t, &h);
  } else {
    chatroom_aside_back(h.r, &h);
  }
}
