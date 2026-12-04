/* moqt_chat's gate: the lobby stats event, path and log fields
 * (gate/chatgate.h). Pure: no side effect anywhere. */

#include "common/fmt/fmt.h"
#include "moqt_chat/server/gate/chatgate_impl.h"

usz chatlobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s) {
  usz n = wired_snprintf(
      out, cap,
      "{\"kind\":%d,\"created_at\":%llu,\"pubkey\":\"\",\"content\":\"\","
      "\"tags\":[[\"rooms\",\"%u\",\"%u\"],[\"people\",\"%u\",\"%u\"]]}",
      CHATLOBBY_KIND, now_s, open, (u32)WIRED_MOQT_CHAT_MAX_ROOMS, people,
      (u32)CHATROOM_PEOPLE * (u32)WIRED_MOQT_CHAT_MAX_ROOMS);
  return n < cap ? n : 0;
}

int chatlobby_path(wired_span path) {
  return wired_span_eq_cstr(path, CHATLOBBY_PATH);
}

usz chatlobby_log(char* line, usz cap, usz n, u64 opened, u64 busy) {
  char num[64];
  wired_snprintf(num, sizeof num, " lobby=%llu lobby_busy=%llu", opened, busy);
  return wired_cstr_append(line, cap, n, wired_span_cstr(num));
}
