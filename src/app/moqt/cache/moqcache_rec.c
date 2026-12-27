#include "app/moqt/cache/moqcache_impl.h"

/* A walk over one tag's records: at is the first one reaching the cursor
 * (index entry i), prev the one before it. */
typedef struct {
  usz          i;
  moqcache_rec prev;
  moqcache_rec at;
} moqcache_walk;

static moqctl_loc moqcache_stop_at(moqcache_rec r, moqctl_loc cur);
static int        moqcache_skips(const moqcache_walk* w, moqctl_loc cur);
static moqctl_loc moqcache_walk_skip(
    const moqcache_walk* w, moqctl_loc cur, moqctl_loc end);
static moqctl_loc moqcache_walk_next(
    const moqcache* c, moqcache_walk* w, u64 tag, moqctl_loc cur);
static int moqcache_picks(const moqcache_pick* k, u64 object);
static int moqcache_passes_by(
    const moqcache_walk* w,
    moqctl_loc           cur,
    moqctl_loc           end,
    const moqcache_pick* k);

/* ===== Walking a FETCH's range ===== */

/* Nothing is at cur, and nothing exists there: its group is cached, and
 * every Location of a cached group is either cached or nonexistent (groups
 * are cached whole). A group never received is Unknown (draft-23 2.1.2: a
 * gap "does not by itself convey any information"), so a skip never
 * crosses into another group. */
static int moqcache_skips(const moqcache_walk* w, moqctl_loc cur) {
  return moqctl_loc_less(cur, moqcache_rec_first(w->at)) &&
         (moqcache_live_in(w->prev, cur) || moqcache_live_in(w->at, cur));
}

static moqctl_loc moqcache_walk_skip(
    const moqcache_walk* w, moqctl_loc cur, moqctl_loc end) {
  if (!moqcache_skips(w, cur)) {
    return cur;
  }
  return moqctl_loc_min(
      moqcache_rec_first(w->at),
      moqctl_loc_min(end, moqctl_loc_of(cur.group + 1, 0)));
}

/* w past the Object at cur (and any copy of it); returns the new cursor. */
static moqctl_loc moqcache_walk_next(
    const moqcache* c, moqcache_walk* w, u64 tag, moqctl_loc cur) {
  moqctl_loc next = moqcache_after(cur);
  while (moqctl_loc_less(moqcache_rec_last(w->at), next)) {
    w->prev = w->at;
    w->at   = moqcache_entry(c, ++w->i, tag);
  }
  return next;
}

static int moqcache_picks(const moqcache_pick* k, u64 object) {
  int hit = 0;
  for (usz i = 0; i < k->n; i++) {
    hit |= (object >= k->lo[i]) & (object <= k->hi[i]);
  }
  return hit;
}

/* cur (below end) holds a cached Object k does not pick. */
static int moqcache_passes_by(
    const moqcache_walk* w,
    moqctl_loc           cur,
    moqctl_loc           end,
    const moqcache_pick* k) {
  return moqctl_loc_less(cur, end) && moqcache_is_obj(w->at, cur) &&
         !moqcache_picks(k, cur.object);
}

moqctl_loc moqcache_skip_to(
    moqcache*            c,
    u64                  tag,
    moqctl_loc           cur,
    moqctl_loc           end,
    const moqcache_pick* k) {
  moqcache_walk w;
  w.i    = moqcache_find(c, tag, cur);
  w.prev = moqcache_entry(c, w.i - 1, tag);
  w.at   = moqcache_entry(c, w.i, tag);
  cur    = moqcache_walk_skip(&w, cur, end);
  while (moqcache_passes_by(&w, cur, end, k)) {
    cur = moqcache_walk_next(c, &w, tag, cur);
    cur = moqcache_walk_skip(&w, cur, end);
  }
  c->hint_off = w.i;
  return cur;
}

moqctl_loc moqcache_skip(moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc end) {
  static const moqcache_pick all = {1, {0}, {~(u64)0}};
  return moqcache_skip_to(c, tag, cur, end, &all);
}

/* Where r, the first record reaching cur, ends the unknown range there: a
 * hole in cur's cached group at r's Object, a tombstone at the next group,
 * anything else at r's group. */
static moqctl_loc moqcache_stop_at(moqcache_rec r, moqctl_loc cur) {
  return moqcache_live_in(r, cur)
             ? moqctl_loc_of(r.group, r.object)
             : moqctl_loc_of(r.group + moqcache_dead(r), 0);
}

/* End (exclusive) of the unknown range at cur (moqcache_stop_at), r the
 * first record reaching it. Never at or before cur, so a cursor only moves
 * forward (a cached group is never partial, so this only guards that
 * invariant). */
moqctl_loc moqcache_unknown_stop(
    moqcache_rec r, moqctl_loc cur, moqctl_loc end) {
  moqctl_loc stop = moqcache_no_entry(r) ? end : moqcache_stop_at(r, cur);
  if (!moqctl_loc_less(cur, stop)) {
    stop = moqctl_loc_of(cur.group, cur.object + 1);
  }
  return moqctl_loc_min(stop, end);
}
