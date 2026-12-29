#include "app/http3/server/sendsess/sendsess_impl.h"

static usz sendsess_live_min(usz off, int live, usz base);
static usz sendsess_log_min_off(const wired_sendsess* s, usz base);
static usz sendsess_requeue_min_off(const wired_sendsess* s, usz base);
static int sendsess_pending(const wired_sendsess* s);

/* Ring-storage reclaim floor and session completion: what stays live once
 * slices are acknowledged, lost or requeued, the bytes in flight, and where
 * the ring stands in the stream. */

void wired_sendsess_extend(wired_sendsess* s, usz added) {
  s->q.len += added;
  s->active = 1;
}

void wired_sendsess_set_base_offset(wired_sendsess* s, u64 base_offset) {
  s->stream_base_offset = base_offset;
}

u64 wired_sendsess_stream_offset(
    const wired_sendsess* s, const wired_sendq_slice* sl) {
  return s->stream_base_offset + sl->offset;
}

usz wired_sendsess_inflight(const wired_sendsess* s) { return s->inflight_n; }

/* off if it is live (a candidate the retransmit path may still read) and
 * lower than the running minimum, else the minimum unchanged. */
static usz sendsess_live_min(usz off, int live, usz base) {
  return live && off < base ? off : base;
}

/* Fold the in-flight log's offsets into the running minimum. */
static usz sendsess_log_min_off(const wired_sendsess* s, usz base) {
  for (usz i = 0; i < s->log_hi; i++) {
    base = sendsess_live_min(s->log[i].sl.offset, s->log[i].inflight, base);
  }
  return base;
}

/* Fold the requeue's offsets into the running minimum. */
static usz sendsess_requeue_min_off(const wired_sendsess* s, usz base) {
  for (usz i = 0; i < s->requeue_n; i++) {
    base = sendsess_live_min(s->requeue[i].offset, 1, base);
  }
  return base;
}

usz wired_sendsess_reclaim_base(const wired_sendsess* s) {
  return sendsess_requeue_min_off(s, sendsess_log_min_off(s, s->q.cur));
}

usz wired_sendsess_ring_room(const wired_sendsess* s, usz cap) {
  return cap - (s->q.len - wired_sendsess_reclaim_base(s));
}

/* 1 while anything is still unsent, requeued, or unacknowledged. */
static int sendsess_pending(const wired_sendsess* s) {
  return !wired_sendq_all_sent(&s->q) || s->requeue_n != 0 ||
         wired_sendsess_inflight(s) != 0;
}

int wired_sendsess_done(wired_sendsess* s) {
  if (!s->active) {
    return 0;
  }
  if (sendsess_pending(s)) {
    return 0;
  }
  s->active = 0;
  return 1;
}

usz wired_sendsess_inflight_slot(const wired_sendsess* s, int slot) {
  return s->inflight_len[slot];
}

int wired_sendsess_on_slot(const wired_sendsess* s, int slot) {
  usz i = 0;
  while (i < s->log_hi && !sendsess_live_on(&s->log[i], slot)) {
    i++;
  }
  return i < s->log_hi;
}

void sendsess_clear_inflight(wired_sendsess* s, usz i) {
  s->log[i].inflight = 0;
  s->inflight_n--;
  sendsess_bytes_out(s, pnkey_slot(s->log[i].pn), s->log[i].sl.len);
}
