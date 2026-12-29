#include "app/http3/server/sendsess/sendsess_impl.h"

static void sendsess_split(wired_sendsess* s, wired_sendq_slice* sl);
static int  sendsess_free_slot(const wired_sendsess* s);
static int  sendsess_too_long(const wired_sendsess* s, usz len);
static int  sendsess_lost_takeable(
    const wired_sendsess* s, const wired_sent_slice* e);
static int  sendsess_lost_find(const wired_sendsess* s);
static void sendsess_take_lost(
    wired_sendsess* s, usz i, wired_sendq_slice* out);
static void sendsess_log_put(
    wired_sendsess* s, usz i, const wired_sendq_slice* sl, u64 pn, u64 now_ms);

/* Use n slices of log, none in flight, and the requeue of rn. */
static void sendsess_use(
    wired_sendsess*    s,
    wired_sent_slice*  log,
    usz                n,
    wired_sendq_slice* requeue,
    u64*               requeue_pn,
    usz                rn) {
  s->log         = log;
  s->log_cap     = n;
  s->requeue     = requeue;
  s->requeue_pn  = requeue_pn;
  s->requeue_cap = rn;
  for (usz i = 0; i < n; i++) {
    log[i].inflight = 0;
  }
}

void wired_sendsess_widen(wired_sendsess* s, wired_sendsess_wide* w) {
  sendsess_use(
      s, w->log, WIRED_SENDSESS_WIDE, w->requeue, w->requeue_pn,
      WIRED_SENDSESS_WIDE + 4);
}

void wired_sendsess_arm(
    wired_sendsess* s, const u8* stream, usz len, usz chunk) {
  wired_sendq_init(&s->q, stream, len, chunk);
  s->active             = 1;
  s->requeue_n          = 0;
  s->pto_count          = 0;
  s->stream_base_offset = 0;
  s->inflight_n         = 0;
  s->inflight_sum       = 0;
  s->lost_n             = 0;
  s->log_hi             = 0;
  for (usz i = 0; i < WIRED_PATH_SLOTS; i++) {
    s->inflight_len[i] = 0;
  }
  sendsess_use(
      s, s->own_log, WIRED_SENDSESS_LOG, s->own_requeue, s->own_requeue_pn,
      SENDSESS_REQUEUE_CAP);
}

/* 1 if len is more than one packet may carry now. */
static int sendsess_too_long(const wired_sendsess* s, usz len) {
  return s->q.chunk && len > s->q.chunk;
}

/* A requeued slice cut at a larger size than the current chunk (the
 * caller lowered it -- RFC 8899 4.3: a black hole dropped the MPS) goes out
 * one chunk at a time, the rest back on the requeue's top so offsets keep
 * their order; resent whole, it would be lost on the same path again. */
static void sendsess_split(wired_sendsess* s, wired_sendq_slice* sl) {
  usz               c = s->q.chunk;
  wired_sendq_slice rest;
  if (!sendsess_too_long(s, sl->len)) {
    return;
  }
  rest = (wired_sendq_slice){sl->offset + c, sl->len - c, sl->fin};
  (void)sendsess_push(s, &rest, s->taken_pn); /* same lost packet */
  sl->len = c;
  sl->fin = 0;
}

/* 1 if e is lost, still in the log, and can be taken: a slice that has to be
 * split needs room in the requeue for its rest. */
static int sendsess_lost_takeable(
    const wired_sendsess* s, const wired_sent_slice* e) {
  return e->inflight && e->pn == PNKEY_LOST &&
         !(sendsess_too_long(s, e->sl.len) & (s->requeue_n >= s->requeue_cap));
}

static int sendsess_lost_find(const wired_sendsess* s) {
  for (usz i = 0; i < s->log_hi; i++) {
    if (sendsess_lost_takeable(s, &s->log[i])) {
      return (int)i;
    }
  }
  return -1;
}

int wired_sendsess_lost_next(const wired_sendsess* s) {
  return s->lost_n ? sendsess_lost_find(s) : -1;
}

static void sendsess_take_lost(
    wired_sendsess* s, usz i, wired_sendq_slice* out) {
  *out               = s->log[i].sl;
  s->log[i].inflight = 0;
  s->inflight_n--;
  s->lost_n--;
  sendsess_split(s, out);
}

int wired_sendsess_take(wired_sendsess* s, wired_sendq_slice* out) {
  int lost    = wired_sendsess_lost_next(s);
  s->taken_pn = 0;
  if (lost >= 0) {
    sendsess_take_lost(s, (usz)lost, out);
    return 1;
  }
  if (s->requeue_n) {
    s->requeue_n--;
    *out        = s->requeue[s->requeue_n];
    s->taken_pn = s->requeue_pn[s->requeue_n];
    sendsess_split(s, out);
    return 1;
  }
  return wired_sendq_next(&s->q, out);
}

/* First free log slot, or -1 when every slot is in flight. */
static int sendsess_free_slot(const wired_sendsess* s) {
  for (usz i = 0; i < s->log_cap; i++) {
    if (!s->log[i].inflight) {
      return (int)i;
    }
  }
  return -1;
}

/* Fill the free log entry i; its bytes are the caller's to count. */
static void sendsess_log_put(
    wired_sendsess* s, usz i, const wired_sendq_slice* sl, u64 pn, u64 now_ms) {
  s->log[i].pn       = pn;
  s->log[i].sl       = *sl;
  s->log[i].inflight = 1;
  s->log[i].sent_ms  = now_ms;
  s->inflight_n++;
  s->log_hi = (usz)u64_max(s->log_hi, (u64)i + 1);
}

int wired_sendsess_sent(
    wired_sendsess* s, const wired_sendq_slice* sl, u64 pn, u64 now_ms) {
  int i = sendsess_free_slot(s);
  if (i < 0) {
    return 0;
  }
  sendsess_log_put(s, (usz)i, sl, pn, now_ms);
  sendsess_bytes_in(s, pnkey_slot(pn), sl->len);
  return 1;
}

/* Room is structural: a slice taken from the requeue freed the very slot it
 * goes back into, a slice taken from the sendq implies the requeue was
 * empty (wired_sendsess_take drains the requeue first), and one that was
 * lost in the log freed its place there, which it takes again when the
 * requeue is full. */
void wired_sendsess_untake(wired_sendsess* s, const wired_sendq_slice* sl) {
  int i;
  if (sendsess_push(s, sl, s->taken_pn)) {
    return;
  }
  i = sendsess_free_slot(s);
  if (i >= 0) {
    sendsess_log_put(s, (usz)i, sl, PNKEY_LOST, 0);
    s->lost_n++;
  }
}
