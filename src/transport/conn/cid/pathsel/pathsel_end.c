#include "common/bytes/util/ct.h"
#include "transport/conn/cid/pathsel/pathsel.h"

/* What ends or repeats a validation: the answer, the timeout, the timer. */

/* Free s and report its path. */
static int pathsel_release(pathsel* p, pathsel_slot* s, pathsel_key* out) {
  *out             = s->key;
  s->in_use        = 0;
  p->matched_small = s->small;
  return 1;
}

/* RFC 9000 8.2.3: resp echoes the latest or the previous challenge. */
static int pathsel_echoes(const pathsel_slot* s, const u8 resp[PATH_DATA]) {
  return ct_diff8(s->data, resp) == 0 ||
         (s->tries && ct_diff8(s->prev, resp) == 0);
}

static int pathsel_answers(const pathsel_slot* s, const u8 resp[PATH_DATA]) {
  return s->in_use && pathsel_echoes(s, resp);
}

int pathsel_match(pathsel* p, const u8 resp[PATH_DATA], pathsel_key* out) {
  for (usz i = 0; i < PATHSEL_SLOTS; i++) {
    if (pathsel_answers(&p->slot[i], resp)) {
      return pathsel_release(p, &p->slot[i], out);
    }
  }
  return 0;
}

static int pathsel_expired(const pathsel_slot* s, u64 now_ms, u64 timeout_ms) {
  return s->in_use && now_ms >= s->first_ms + timeout_ms;
}

/* The latest datagram's path keeps the budget its slot had: the end of the
 * connection may have to go there. */
static void pathsel_keep_rx(pathsel* p, const pathsel_slot* s) {
  if (pathsel_key_eq(&s->key, &p->fresh)) {
    p->fresh_n  = s->rx_bytes;
    p->fresh_tx = s->tx_bytes;
  }
}

int pathsel_expire(pathsel* p, u64 now_ms, u64 timeout_ms, pathsel_key* out) {
  for (usz i = 0; i < PATHSEL_SLOTS; i++) {
    if (pathsel_expired(&p->slot[i], now_ms, timeout_ms)) {
      pathsel_keep_rx(p, &p->slot[i]);
      return pathsel_release(p, &p->slot[i], out);
    }
  }
  return 0;
}

static int pathsel_resend(const pathsel_slot* s, u64 now_ms, u64 pto_ms) {
  return s->in_use && now_ms >= s->last_ms + (pto_ms << s->tries);
}

pathsel_slot* pathsel_resend_due(pathsel* p, u64 now_ms, u64 pto_ms) {
  for (usz i = 0; i < PATHSEL_SLOTS; i++) {
    if (pathsel_resend(&p->slot[i], now_ms, pto_ms)) {
      return &p->slot[i];
    }
  }
  return 0;
}
