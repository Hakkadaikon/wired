/* moqt_chat's per-step work, in fixed order: hub tick, room tick, lobby
 * publish, NIP-05 poll, GOAWAY on shutdown, the 10 s stats. ctx is the
 * chatsrv. */

#include "moqt_chat/server/srv/chatsrv.h"

/* wired_srvrun_on_step-shaped: paces the hub's live track (moqtrun.h's
 * wired_moqt_tick doc), runs the room timers and lookups, sends GOAWAY
 * once a shutdown starts, and emits the relay-stats line every 10 seconds
 * while sessions are live, so a deployment's docker logs show whether
 * refusals or session drops are ongoing without waiting for shutdown. */
void chatsrv_on_step(void* ctx, u64 now_ms) {
  chatsrv* v = ctx;
  u64      now_s;
  wired_moqt_tick(&v->hub, now_ms);
  now_s = wired_clock_epoch_secs();
  chatgate_tick(&v->gate, now_ms, now_s);
  chatsrv_lobby_publish(v, now_s);
  chatroom_nip05_poll(&v->nip05, &v->gate.rooms, now_ms);
  chatsrv_goaway_step(v);
  chatsrv_stats_step(v, now_ms);
}
