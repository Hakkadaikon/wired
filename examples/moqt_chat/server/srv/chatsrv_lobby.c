/* moqt_chat's lobby in the server: the aux listener on --lobby-port and
 * the kind-20312 status event re-published when the counts change (the
 * lobby rules themselves are gate/chatlobby.c). */

#include "moqt_chat/server/srv/chatsrv.h"

/* The lobby listener: cfg->lobby_port as the SDK's aux listener. */
void chatsrv_lobby_setup(wired_srvrun_opt* run, u16 port) {
  char line[48];
  if (!port) {
    return;
  }
  run->aux_port  = port;
  run->aux_conns = CHATROOM_LOBBY_CONNS;
  wired_snprintf(line, sizeof line, "moqt lobby: port %u\n", (u32)port);
  wired_log_str(line);
}

static int chatsrv_lobby_diff(const chatsrv* v, u32 open, u32 people) {
  return !v->lobby_sent || v->lobby_open != open || v->lobby_people != people;
}

int chatsrv_lobby_changed(chatsrv* v, u32 open, u32 people) {
  int changed = chatsrv_lobby_diff(v, open, people);
  if (changed) {
    v->lobby_sent   = 1;
    v->lobby_open   = open;
    v->lobby_people = people;
  }
  return changed;
}

/* Re-publishes the lobby status event when the counts changed (the first
 * step always publishes). One wire: the send path copies it. */
void chatsrv_lobby_publish(chatsrv* v, u64 now_s) {
  char ev[CHATROOM_LOBBY_EVENT_MAX];
  u32  open, people;
  usz  n;
  chatroom_stats(&v->gate.rooms, &open, &people);
  if (!chatsrv_lobby_changed(v, open, people)) {
    return;
  }
  n = chatroom_lobby_event(ev, sizeof ev, open, people, now_s);
  wired_moqt_publish_blob(
      &v->hub, wired_span_cstr(CHATROOM_LOBBY_TRACK), CHATROOM_LOBBY_ALIAS,
      wired_span_of((const u8*)ev, n),
      wired_mspan_of(v->lobby_wire, sizeof v->lobby_wire));
}
