/* moqt_chat's gate: the lobby stats event and lobby sessions
 * (gate/chatlobby.h). Pure: no side effect anywhere. */

#include "moqt_chat/server/gate/chatlobby.h"

#include "common/fmt/fmt.h"

usz chatroom_lobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s) {
  usz n = wired_snprintf(
      out, cap,
      "{\"kind\":%d,\"created_at\":%llu,\"pubkey\":\"\",\"content\":\"\","
      "\"tags\":[[\"rooms\",\"%u\",\"%u\"],[\"people\",\"%u\",\"%u\"]]}",
      CHATROOM_LOBBY_KIND, now_s, open, (u32)WIRED_MOQT_CHAT_MAX_ROOMS, people,
      (u32)CHATROOM_PEOPLE * (u32)WIRED_MOQT_CHAT_MAX_ROOMS);
  return n < cap ? n : 0;
}

int chatroom_lobby_path(wired_span path) {
  return wired_span_eq_cstr(path, CHATROOM_LOBBY_PATH);
}

int chatroom_lobby_of(chatgate* g, const wired_wt_session* s) {
  chatpend* p = chatroom_pend_of(g, s);
  return p && p->lobby;
}

usz chatroom_lobby_log(char* line, usz cap, usz n, u64 opened, u64 busy) {
  char num[64];
  wired_snprintf(num, sizeof num, " lobby=%llu lobby_busy=%llu", opened, busy);
  return wired_cstr_append(line, cap, n, wired_span_cstr(num));
}
