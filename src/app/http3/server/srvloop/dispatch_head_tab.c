#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* The entries of wired_srvloop.heads, which dispatch_head.c joins the
 * pieces of a cut stream header in. */

static int                 head_is(const wired_srvloop_head* h, u64 id);
static usz                 head_start(const wired_srvloop* l);
static wired_srvloop_head* head_at(wired_srvloop* l, usz k);
static usz                 head_index(const wired_srvloop* l, u64 id);
static usz                 head_vacant(const wired_srvloop* l);
static int                 uni_had_slot(const wired_srvloop* l, u64 id);
static int                 uni_end_counted(const wired_srvloop* l, u64 id);

static int head_is(const wired_srvloop_head* h, u64 id) {
  return h->used && h->stream_id == id;
}

/* Where a search starts: past the end while no entry is held. */
static usz head_start(const wired_srvloop* l) {
  return l->heads.n ? 0 : WIRED_SRVLOOP_HEAD_MAX;
}

static wired_srvloop_head* head_at(wired_srvloop* l, usz k) {
  return k < WIRED_SRVLOOP_HEAD_MAX ? &l->heads.e[k] : 0;
}

static usz head_index(const wired_srvloop* l, u64 id) {
  usz k = head_start(l);
  while (k < WIRED_SRVLOOP_HEAD_MAX && !head_is(&l->heads.e[k], id)) {
    k++;
  }
  return k;
}

static usz head_vacant(const wired_srvloop* l) {
  usz k = 0;
  while (k < WIRED_SRVLOOP_HEAD_MAX && l->heads.e[k].used) {
    k++;
  }
  return k;
}

/* id has a WebTransport slot, or had one: its credit goes back with that. */
static int uni_had_slot(const wired_srvloop* l, u64 id) {
  return wired_srvloop_wt_uni_slot_find(l, id) >= 0 ||
         wired_srvloop_closed_has(&l->wt_uni_closed, id);
}

static int uni_end_counted(const wired_srvloop* l, u64 id) {
  return uni_had_slot(l, id) || wired_srvloop_closed_has(&l->heads.ended, id);
}

/* RFC 9000 4.6: client uni stream id ended without a slot: the peer may
 * open one more, counted at the first call for id only. */
void srvloop_uni_end(wired_srvloop* l, u64 id) {
  if (uni_end_counted(l, id)) {
    return;
  }
  wired_srvloop_closed_mark(&l->heads.ended, id);
  l->heads.ended_n++;
}

/* RFC 9114 6.2: the type of client uni stream id is known and nothing here
 * reads the stream: its bytes are discarded. */
int srvloop_uni_discarded(const wired_srvloop* l, u64 id) {
  return wired_srvloop_wt_uni_slot_find(l, id) < 0 &&
         wired_srvloop_closed_has(&l->uni_typed, id) &&
         !srvloop_crit_has(l, id);
}

/* A frame of client uni stream id was taken: a discarded stream is over
 * once every byte of it is in, or it was reset. */
void srvloop_uni_note_in(wired_srvloop* l, u64 id) {
  if (srvloop_uni_discarded(l, id) && srvloop_rxacct_all_in(l, id)) {
    srvloop_uni_end(l, id);
  }
}

int srvloop_head_held(const wired_srvloop* l, u64 stream_id) {
  return head_index(l, stream_id) < WIRED_SRVLOOP_HEAD_MAX;
}

wired_srvloop_head* srvloop_head_find(wired_srvloop* l, u64 stream_id) {
  return head_at(l, head_index(l, stream_id));
}

void srvloop_head_drop(wired_srvloop* l, wired_srvloop_head* h) {
  h->used = 0;
  l->heads.n--;
}

void srvloop_head_forget(wired_srvloop* l, u64 stream_id) {
  wired_srvloop_head* h = srvloop_head_find(l, stream_id);
  if (h) {
    srvloop_head_drop(l, h);
  }
}

/* With no entry free the packet goes unacknowledged, as when the stray
 * stash is full. */
wired_srvloop_head* srvloop_head_claim(wired_srvloop* l, u64 stream_id) {
  wired_srvloop_head* h = head_at(l, head_vacant(l));
  if (!h) {
    l->strays.refused = 1;
    return 0;
  }
  *h = (wired_srvloop_head){.stream_id = stream_id, .used = 1};
  l->heads.n++;
  return h;
}
