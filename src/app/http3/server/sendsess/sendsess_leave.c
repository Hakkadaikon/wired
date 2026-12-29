#include "app/http3/server/sendsess/sendsess_impl.h"

/* RFC 10069 5.6: the slices of a path that is not used any more leave it. */

static int sendsess_same(
    const wired_sendq_slice* a, const wired_sendq_slice* b) {
  return a->offset == b->offset && a->len == b->len;
}

static int sendsess_queued(
    const wired_sendsess* s, const wired_sendq_slice* sl) {
  usz i = 0;
  while (i < s->requeue_n && !sendsess_same(&s->requeue[i], sl)) {
    i++;
  }
  return i < s->requeue_n;
}

/* Log entry e holds sl, but not in flight on slot. */
static int sendsess_holds_off(
    const wired_sent_slice* e, const wired_sendq_slice* sl, int slot) {
  return e->inflight && !pnkey_on(e->pn, slot) && sendsess_same(&e->sl, sl);
}

static int sendsess_logged_off(
    const wired_sendsess* s, const wired_sendq_slice* sl, int slot) {
  usz i = 0;
  while (i < s->log_hi && !sendsess_holds_off(&s->log[i], sl, slot)) {
    i++;
  }
  return i < s->log_hi;
}

/* shortcut: every slice that leaves a path walks the requeue and the log, so a
 * path given up with all of a large response on it takes WIRED_SENDSESS_WIDE^2
 * steps; index the slices by offset if a path change ever shows as a pause. */
static int sendsess_twin(
    const wired_sendsess* s, const wired_sendq_slice* sl, int slot) {
  return sendsess_queued(s, sl) || sendsess_logged_off(s, sl, slot);
}

/* Log entry i, if in flight on slot, leaves the log: into the requeue, unless
 * a copy of its slice (sendsess_copy) is there or in flight elsewhere. */
static int sendsess_leave(wired_sendsess* s, usz i, int slot) {
  const wired_sendq_slice* sl = &s->log[i].sl;
  if (!sendsess_live_on(&s->log[i], slot)) {
    return 0;
  }
  if (sendsess_twin(s, sl, slot)) {
    sendsess_clear_inflight(s, i);
    return 1;
  }
  return sendsess_requeue(s, i, s->log[i].pn + 1);
}

usz wired_sendsess_requeue_slot(
    wired_sendsess* s, int slot, wired_sendsess_lost_slice* moved, usz cap) {
  usz n = 0;
  for (usz i = 0; i < s->log_hi; i++) {
    if (sendsess_leave(s, i, slot)) {
      sendsess_report_lost(s, &s->log[i], moved, cap, n);
      n++;
    }
  }
  return n;
}

/* Requeue entry i no longer names its lost packet if that was on slot (an
 * unknown one, 0, reads as PNKEY_LOST: on no slot). */
static int sendsess_forget_queued(wired_sendsess* s, usz i, int slot) {
  if (!pnkey_on(s->requeue_pn[i] - 1, slot)) {
    return 0;
  }
  s->requeue_pn[i] = 0;
  return 1;
}

/* Log entry i, if in flight on slot, waits for a resend without a packet
 * number: in the requeue, or in its place if that is full. */
static int sendsess_forget_logged(wired_sendsess* s, usz i, int slot) {
  wired_sent_slice* e = &s->log[i];
  if (!sendsess_live_on(e, slot)) {
    return 0;
  }
  if (!sendsess_requeue(s, i, 0)) {
    sendsess_bytes_out(s, slot, e->sl.len);
    e->pn = PNKEY_LOST;
    s->lost_n++;
  }
  return 1;
}

usz wired_sendsess_forget(wired_sendsess* s, int slot) {
  usz n = 0;
  for (usz i = 0; i < s->requeue_n; i++) {
    n += (usz)sendsess_forget_queued(s, i, slot);
  }
  for (usz i = 0; i < s->log_hi; i++) {
    n += (usz)sendsess_forget_logged(s, i, slot);
  }
  return n;
}
