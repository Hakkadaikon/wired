/* moqt_chat rooms: who may enter without proving an identity -- the guest
 * rule (room/chatroom.h). Pure: it never changes the table. */

#include "moqt_chat/server/room/chatroom_impl.h"

static int chatroom_guest_open(const chatroom* r) {
  return r->state == CHATROOM_LIVE && r->auth == 0;
}

static int chatroom_guest_seat(const chatroom* r, const chatroom_who* w) {
  return chatroom_guest_open(r) && chatroom_join_rule(r, w) == CHATROOM_R_NONE;
}

/* Every refusal is the one answer invalid-path, so a guest learns nothing
 * about a room it may not enter (full, login-required, ended, absent). */
chatroom_reason chatroom_decide_guest(
    const chatroom_table* t, const chatroom_who* w, usz* slot) {
  const chatroom* r = chatroom_find(t, w->room);
  if (!r) {
    return CHATROOM_R_INVALID_PATH;
  }
  if (!chatroom_guest_seat(r, w)) {
    return CHATROOM_R_INVALID_PATH;
  }
  *slot = (usz)(r - t->room);
  return CHATROOM_R_NONE;
}
