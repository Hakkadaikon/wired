#include "transport/qmux/mon/qxmon.h"

/* Abuse thresholds (draft-ietf-quic-qmux-02 12.2). shortcut: fixed
 * windows let up to twice a limit through across a window edge; move to a
 * sliding window if that burst matters. */

static int qxmon_stale(const qxmon_win* w, u64 win_ms, u64 now_ms) {
  return w->count == 0 || now_ms - w->start_ms >= win_ms;
}

/* Add add events to w (window win_ms opening at its first event); 1 while
 * the count stays within limit. */
static int qxmon_hit(qxmon_win* w, u64 add, u64 limit, u64 win_ms, u64 now) {
  if (qxmon_stale(w, win_ms, now)) {
    w->start_ms = now;
    w->count    = 0;
  }
  w->count += add;
  return w->count <= limit;
}

int qxmon_record(qxmon* m, usz size, u64 now_ms) {
  return qxmon_hit(
      &m->rec, size < QXMON_SMALL_REC_BYTES, QXMON_SMALL_REC_PER_S, 1000,
      now_ms);
}

int qxmon_padding(qxmon* m, usz n, u64 now_ms) {
  return qxmon_hit(&m->pad, n, QXMON_PADDING_PER_S, 1000, now_ms);
}

int qxmon_ping(qxmon* m, u64 now_ms) {
  return qxmon_hit(&m->ping, 1, QXMON_PING_PER_10S, 10000, now_ms);
}

int qxmon_credit(qxmon* m, u64 increment, u64 now_ms) {
  return qxmon_hit(
      &m->credit, increment < QXMON_TINY_CREDIT_BYTES, QXMON_TINY_CREDIT_PER_S,
      1000, now_ms);
}
