#ifndef APP_MOQT_CACHE_MOQCACHE_KEEP_H
#define APP_MOQT_CACHE_MOQCACHE_KEEP_H

/* The groups an eviction takes last (moqcache.h MOQCACHE_KEEP_ONE): what
 * every track may keep, and the open ones; moqcache_evict.c only. */

#include "app/moqt/cache/moqcache_impl.h"

/* What the walk of moqcache_keep may still keep: of track tag, and of all. */
typedef struct {
  u64 tag;
  usz one;
  usz all;
} moqcache_share;

/* What keeping r takes of a share: its bytes, or its part of the records
 * when that is more. A tombstone fits none: nothing is lost with it. */
static inline usz moqcache_keep_cost(const moqcache* c, moqcache_rec r) {
  return moqcache_dead(r)
             ? c->cap
             : u64_max(moqcache_rec_need(r), c->cap / MOQCACHE_MAX_RECS);
}

/* The first index entry of the group whose last one is end - 1, *cost what
 * keeping the group takes. It steps from entry to entry: a search per group
 * would cost more than the pass that follows. */
static inline usz moqcache_group_low(const moqcache* c, usz end, usz* cost) {
  moqcache_rec last = moqcache_rec_at(c, c->idx[end - 1]);
  usz          i    = end;
  for (*cost = 0; i > 0; i--) {
    moqcache_rec r = moqcache_rec_at(c, c->idx[i - 1]);
    if ((r.tag ^ last.tag) | (r.group ^ last.group)) {
      break;
    }
    *cost += moqcache_keep_cost(c, r);
  }
  return i;
}

/* MOQCACHE_KEPT, with cost taken off s, when it holds that much; else 0. */
static inline u32 moqcache_share_take(moqcache_share* s, usz cost) {
  if (cost > u64_min(s->one, s->all)) {
    return 0;
  }
  s->one -= cost;
  s->all -= cost;
  return MOQCACHE_KEPT;
}

/* The mark of v's group, the next older one in the walk of moqcache_keep:
 * the first one of a track is its newest, and open unless the arriving r
 * closes it. */
static inline u32 moqcache_mark(
    const moqcache* c,
    moqcache_share* s,
    moqcache_rec    v,
    moqcache_rec    r,
    usz             cost) {
  u32 open = 0;
  if (s->tag != v.tag) {
    s->tag = v.tag;
    s->one = c->cap / MOQCACHE_KEEP_ONE;
    open   = moqcache_stays_open(v, r) ? MOQCACHE_OPEN : 0;
  }
  return u64_max(open, moqcache_share_take(s, cost));
}

/* Marks the newest groups of every track within its share, and the open
 * ones, for a later turn of the eviction for r (MOQCACHE_TURN); its
 * moqcache_squeeze takes the marks off. */
static inline void moqcache_keep(moqcache* c, moqcache_rec r) {
  moqcache_share s = {~(u64)0, 0, c->cap / MOQCACHE_KEEP_ALL}; /* no tag */
  usz            cost, i;
  for (usz end = c->recs; end > 0;) {
    i              = moqcache_group_low(c, end, &cost);
    moqcache_rec v = moqcache_rec_at(c, c->idx[i]);
    for (u32 at = moqcache_mark(c, &s, v, r, cost); end > i; end--) {
      moqcache_set_at(c, c->idx[end - 1], at);
    }
  }
}

#endif
