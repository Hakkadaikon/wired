/* moqt_chat's gate context (gate/chatgate.h): init and the tick order. */

#include "moqt_chat/server/gate/chatgate_impl.h"

/* Admission's BIP-340 verifications per CHATGATE_REFILL_MS: at most 320 a
 * second, however often the loop turns. */
#define CHATGATE_VERIFY_CAP 8
#define CHATGATE_REFILL_MS 25

void chatgate_init(chatgate* g) {
  bytes_memset(g, 0, sizeof *g);
  chatroom_init(&g->rooms);
  nip98_replay_init(&g->replay, 0);
}

/* Both verify budgets, admission's and each room's tap's, start again once
 * CHATGATE_REFILL_MS passed since they last did. A clock set back wraps the
 * difference and refills, so it never holds them empty. */
static void chatgate_refill(chatgate* g, u64 now_ms) {
  if (now_ms - g->refill_ms < CHATGATE_REFILL_MS) {
    return;
  }
  g->refill_ms = now_ms;
  g->verifies  = 0;
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    g->rooms.room[i].taps = 0;
  }
}

/* Due rooms end (and the domain clock moves) before pending expiry;
 * expiry reads neither the clock nor the budget. */
void chatgate_tick(chatgate* g, u64 now_ms, u64 now_s) {
  chatroom_tick(&g->rooms, now_ms, now_s);
  chatpend_expire(g, now_ms);
  chatgate_refill(g, now_ms);
}

int chatgate_spend_verify(chatgate* g) {
  if (g->verifies >= CHATGATE_VERIFY_CAP) {
    return 0;
  }
  g->verifies++;
  return 1;
}
