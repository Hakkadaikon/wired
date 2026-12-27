#include "app/moqt/cache/moqcache_impl.h"

static int  moqcache_spares(const moqcache* c, moqcache_rec v, moqcache_rec r);
static usz  moqcache_evict_at(moqcache* c, moqcache_rec v, moqcache_rec r);
static int  moqcache_freed(const moqcache* c, usz need, usz recs);
static void moqcache_make_room(moqcache* c, moqcache_rec r, usz need);
static int  moqcache_put(moqcache* c, moqcache_rec r, const u8* p, usz len);
static int  moqcache_may_store(const moqcache* c, moqcache_rec r, usz n);
static int  moqcache_store(moqcache* c, moqcache_rec r, wired_span payload);

/* ----- which group goes ----- */

/* v does not go for r: moqcache_no_victim, or an open group's tombstone,
 * which keeps that group's later Objects out until the group closes. */
static int moqcache_spares(const moqcache* c, moqcache_rec v, moqcache_rec r) {
  return moqcache_no_victim(v, r) ||
         (moqcache_dead(v) && moqcache_stays_open(c, v, r));
}

/* Evicts v's group for r unless v is spared; the records that go with the
 * next moqcache_squeeze. A closed group goes whole; an open one (another
 * track's group still arriving) becomes a tombstone, so it is never left
 * partial. */
static usz moqcache_evict_at(moqcache* c, moqcache_rec v, moqcache_rec r) {
  usz i, end;
  if (moqcache_spares(c, v, r)) {
    return 0;
  }
  i   = moqcache_group_at(c, v.tag, v.group);
  end = moqcache_group_end(c, v.tag, v.group);
  if (moqcache_stays_open(c, v, r)) {
    moqcache_entomb(c, i, end);
    return end - i - 1;
  }
  moqcache_condemn(c, i, end);
  return end - i;
}

/* ----- room for one more record ----- */

/* Without the waste and recs of its records, c has room for need bytes and
 * its spare part (MOQCACHE_SPARE). */
static int moqcache_freed(const moqcache* c, usz need, usz recs) {
  need = u64_max(need, c->cap / MOQCACHE_SPARE);
  return c->used - c->waste + need <= c->cap &&
         c->recs - recs <=
             MOQCACHE_MAX_RECS - MOQCACHE_MAX_RECS / MOQCACHE_SPARE;
}

/* Evicts the oldest groups other than r's until moqcache_freed, as far as
 * there are any. */
static void moqcache_make_room(moqcache* c, moqcache_rec r, usz need) {
  usz recs = 0;
  for (usz off = 0; off < c->used && !moqcache_freed(c, need, recs);) {
    moqcache_rec v = moqcache_rec_at(c, off);
    recs += moqcache_evict_at(c, v, r);
    off += moqcache_rec_size(v);
  }
  moqcache_squeeze(c);
}

/* Writes r (+ len bytes at p), after an eviction when the cache is full;
 * 0 when it cannot fit (open groups' tombstones hold the rest). */
static int moqcache_put(moqcache* c, moqcache_rec r, const u8* p, usz len) {
  usz need = MOQCACHE_HDR + len;
  if (!moqcache_has_room(c, need)) {
    moqcache_make_room(c, r, need);
  }
  if (!moqcache_has_room(c, need)) {
    return 0;
  }
  moqcache_write(c, r, p, len);
  return 1;
}

/* ----- storing an Object ----- */

/* An Object of n bytes that expired on arrival (draft-18 12.3) is not
 * stored either: the next lookup would pass over all records to remove
 * it. */
static int moqcache_may_store(const moqcache* c, moqcache_rec r, usz n) {
  return n <= MOQCACHE_OBJ_MAX && c->now < r.exp;
}

/* Caches r unless its group could then no longer be held whole. */
static int moqcache_store(moqcache* c, moqcache_rec r, wired_span payload) {
  return moqcache_may_store(c, r, payload.n) &&
         moqcache_whole_fits(c, r, MOQCACHE_HDR + payload.n) &&
         moqcache_put(c, r, payload.p, payload.n);
}

/* The group cannot be held whole: a tombstone takes its place (none when
 * not even that fits -- the arena is below the ceiling in moqcache.h). */
void moqcache_kill(moqcache* c, u64 tag, u64 group) {
  usz i   = moqcache_group_at(c, tag, group);
  usz end = moqcache_group_end(c, tag, group);
  if (i == end) {
    moqcache_put(c, moqcache_tomb(tag, group), 0, 0);
  } else if (!moqcache_dead(moqcache_rec_at(c, c->idx[i]))) {
    moqcache_entomb(c, i, end);
    moqcache_unlist(c, i + 1, end);
  }
}

void moqcache_append_exp(
    moqcache* c, u64 tag, u64 group, u64 object, wired_span payload, u64 exp) {
  moqcache_rec r = {tag, group, object, exp, (u32)payload.n, 0};
  if (moqcache_group_dead(c, tag, group)) {
    return;
  }
  if (!moqcache_store(c, r, payload)) {
    moqcache_kill(c, tag, group);
    return;
  }
  c->next_exp = u64_min(c->next_exp, exp);
}

void moqcache_append(
    moqcache* c, u64 tag, u64 group, u64 object, wired_span payload) {
  moqcache_append_exp(c, tag, group, object, payload, ~(u64)0);
}
