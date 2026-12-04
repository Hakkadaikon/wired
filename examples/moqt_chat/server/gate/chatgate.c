/* moqt_chat's gate context (gate/chatgate.h): init and the tick order. */

#include "moqt_chat/server/gate/chatgate_impl.h"

/* BIP-340 verifications per tick (CPU DoS on the one loop thread). */
#define CHATGATE_VERIFY_CAP 8

void chatgate_init(chatgate* g) {
  bytes_memset(g, 0, sizeof *g);
  chatroom_init(&g->rooms);
  nip98_replay_init(&g->replay, 0);
}

/* Due rooms end (and the domain clock moves) before pending expiry;
 * expiry reads neither the clock nor the budget, so the order within this
 * tick is the one the old single tick had. */
void chatgate_tick(chatgate* g, u64 now_ms, u64 now_s) {
  chatroom_tick(&g->rooms, now_ms, now_s);
  chatpend_expire(g, now_ms);
  g->verifies = 0;
}

int chatgate_spend_verify(chatgate* g) {
  if (g->verifies >= CHATGATE_VERIFY_CAP) {
    return 0;
  }
  g->verifies++;
  return 1;
}
