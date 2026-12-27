#include "app/http3/server/sendsess/sendsess_impl.h"

static usz peek_one(const wired_sent_slice* e, u64 lo, u64 hi, u64* newest);
static int sendsess_hit(const wired_sent_slice* e, u64 lo, u64 hi);
static int sendsess_requeue_acked(
    const wired_sendsess* s, usz i, u64 lo, u64 hi);
static int sendsess_other_on(const wired_sendsess* s, int slot, int but, int i);
static int sendsess_older(const wired_sendsess* s, int best, usz i);

/* Fold one log entry into the peek accumulation. */
static usz peek_one(const wired_sent_slice* e, u64 lo, u64 hi, u64* newest) {
  if (!sendsess_hit(e, lo, hi)) {
    return 0;
  }
  if (e->sent_ms > *newest) {
    *newest = e->sent_ms;
  }
  return e->sl.len;
}

usz wired_sendsess_peek_ack(
    const wired_sendsess* s, u64 lo, u64 hi, u64* newest_sent_ms) {
  usz n      = 0;
  u64 newest = 0;
  for (usz i = 0; i < s->log_hi; i++) {
    n += peek_one(&s->log[i], lo, hi, &newest);
  }
  if (n) {
    *newest_sent_ms = newest;
  }
  return n;
}

int wired_sendsess_covered(const wired_sent_slice* e, u64 lo, u64 hi) {
  return e->inflight && e->pn >= lo && e->pn <= hi;
}

/* 1 if in-flight entry e is acknowledged by [lo, hi]. */
static int sendsess_hit(const wired_sent_slice* e, u64 lo, u64 hi) {
  return wired_sendsess_covered(e, lo, hi);
}

void wired_sendsess_ack(wired_sendsess* s, u64 lo, u64 hi) {
  s->pto_count = 0; /* the peer is alive: probe budget starts over */
  for (usz i = 0; i < s->log_hi; i++) {
    if (sendsess_hit(&s->log[i], lo, hi)) {
      sendsess_clear_inflight(s, i);
    }
  }
}

/* 1 if requeue entry i was lost on a packet inside [lo, hi]. */
static int sendsess_requeue_acked(
    const wired_sendsess* s, usz i, u64 lo, u64 hi) {
  u64 pn1 = s->requeue_pn[i];
  return pn1 > lo && pn1 - 1 <= hi;
}

/* Order inside the requeue does not matter (each entry is an independent
 * slice), so a dropped entry is replaced by the last one. */
void wired_sendsess_ack_requeued(wired_sendsess* s, u64 lo, u64 hi) {
  usz i = 0;
  while (i < s->requeue_n) {
    if (!sendsess_requeue_acked(s, i, lo, hi)) {
      i++;
      continue;
    }
    s->requeue_n--;
    s->requeue[i]    = s->requeue[s->requeue_n];
    s->requeue_pn[i] = s->requeue_pn[s->requeue_n];
  }
}

/* 1 if log[i] is older (smaller pn) than log[best], both on one path. */
static int sendsess_older(const wired_sendsess* s, int best, usz i) {
  return best < 0 || s->log[i].pn < s->log[(usz)best].pn;
}

/* 1 if log entry i is in flight on slot and is not entry but. */
static int sendsess_other_on(
    const wired_sendsess* s, int slot, int but, int i) {
  return i != but && sendsess_live_on(&s->log[i], slot);
}

int sendsess_oldest(const wired_sendsess* s, int slot, int but) {
  int best = -1;
  for (int i = 0; i < (int)s->log_hi; i++) {
    if (sendsess_other_on(s, slot, but, i) & sendsess_older(s, best, (usz)i)) {
      best = i;
    }
  }
  return best;
}

int wired_sendsess_oldest_sent_ms(const wired_sendsess* s, int slot, u64* out) {
  int i = sendsess_oldest(s, slot, -1);
  if (i < 0) {
    return 0;
  }
  *out = s->log[(usz)i].sent_ms;
  return 1;
}
