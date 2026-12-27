#ifndef APP_HTTP3_SERVER_SENDSESS_SENDSESS_IMPL_H
#define APP_HTTP3_SERVER_SENDSESS_SENDSESS_IMPL_H

/* Internal to the sendsess*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "app/http3/server/sendsess/sendsess.h"
#include "common/bytes/util/num.h"
#include "transport/recovery/detect/recovery/lossdetect.h"

/* Index of the oldest entry in flight on slot other than but, -1 if none. */
int sendsess_oldest(const wired_sendsess* s, int slot, int but);

/* Clear log entry i's inflight flag and take it out of the running
 * inflight_n / inflight_len totals (i must be in flight). */
void sendsess_clear_inflight(wired_sendsess* s, usz i);
/* Move log entry i's slice to the requeue under pn1 (sendsess_push). Returns
 * 0 if that is full: the entry stays in flight and the next pass picks it up
 * again. */
int sendsess_requeue(wired_sendsess* s, usz i, u64 pn1);
/* Report one lost slice to the caller's array (skipped without one). */
void sendsess_report_lost(
    const wired_sendsess*      s,
    const wired_sent_slice*    e,
    wired_sendsess_lost_slice* lost,
    usz                        cap,
    usz                        i);

/* Count len stream bytes in flight on slot; _out takes them away again. */
static inline void sendsess_bytes_in(wired_sendsess* s, int slot, usz len) {
  s->inflight_len[slot] += len;
  s->inflight_sum += len;
}

static inline void sendsess_bytes_out(wired_sendsess* s, int slot, usz len) {
  s->inflight_len[slot] -= len;
  s->inflight_sum -= len;
}

/* Put sl on the requeue; pn1 is 1 + the key of the packet it was lost on, 0
 * when unknown. Returns 0, doing nothing, if the requeue is full. */
static inline int sendsess_push(
    wired_sendsess* s, const wired_sendq_slice* sl, u64 pn1) {
  if (s->requeue_n >= SENDSESS_REQUEUE_CAP) {
    return 0;
  }
  s->requeue_pn[s->requeue_n] = pn1;
  s->requeue[s->requeue_n++]  = *sl;
  return 1;
}

/* 1 if log entry e is in flight on slot (one lost in the log is on none). */
static inline int sendsess_live_on(const wired_sent_slice* e, int slot) {
  return e->inflight && pnkey_on(e->pn, slot);
}

#endif
