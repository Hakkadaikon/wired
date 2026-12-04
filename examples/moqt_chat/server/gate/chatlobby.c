/* moqt_chat rooms: the lobby stats event and lobby sessions (room/chatroom.h).
 * Pure: no side effect but the stored lobby_* fields in
 * chatroom_lobby_changed. */

#include "moqt_chat/server/gate/chatlobby.h"

#include "common/fmt/fmt.h"

void chatroom_stats(const chatroom_table* t, u32* open, u32* people) {
  u32 o = 0, p = 0;
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    if (chatroom_open(&t->room[i])) {
      o++;
      p += t->room[i].n;
    }
  }
  *open   = o;
  *people = p;
}

usz chatroom_lobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s) {
  usz n = wired_snprintf(
      out, cap,
      "{\"kind\":%d,\"created_at\":%llu,\"pubkey\":\"\",\"content\":\"\","
      "\"tags\":[[\"rooms\",\"%u\",\"%u\"],[\"people\",\"%u\",\"%u\"]]}",
      CHATROOM_LOBBY_KIND, now_s, open, (u32)WIRED_MOQT_CHAT_MAX_ROOMS, people,
      (u32)CHATROOM_PEOPLE * (u32)WIRED_MOQT_CHAT_MAX_ROOMS);
  return n < cap ? n : 0;
}

static int chatroom_lobby_diff(const chatroom_table* t, u32 open, u32 people) {
  return !t->lobby_sent || t->lobby_open != open || t->lobby_people != people;
}

int chatroom_lobby_changed(chatroom_table* t, u32 open, u32 people) {
  int changed = chatroom_lobby_diff(t, open, people);
  if (changed) {
    t->lobby_sent   = 1;
    t->lobby_open   = open;
    t->lobby_people = people;
  }
  return changed;
}

int chatroom_lobby_path(wired_span path) {
  return wired_span_eq_cstr(path, CHATROOM_LOBBY_PATH);
}

int chatroom_lobby_of(chatroom_table* t, const wired_wt_session* s) {
  chatroom_pending* p = chatroom_pend_of(t, s);
  return p && p->lobby;
}

usz chatroom_lobby_log(char* line, usz cap, usz n, u64 opened, u64 busy) {
  char num[64];
  wired_snprintf(num, sizeof num, " lobby=%llu lobby_busy=%llu", opened, busy);
  return wired_cstr_append(line, cap, n, wired_span_cstr(num));
}
