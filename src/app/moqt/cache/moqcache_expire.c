#include "app/moqt/cache/moqcache_impl.h"

static int moqcache_ahead(moqcache_rec r, u64 tag, moqctl_loc l, int upto);
static int moqcache_entry_ahead(
    const moqcache* c, usz i, u64 tag, moqctl_loc l);
static int  moqcache_is_pos(const moqcache* c, usz i, u64 tag, moqctl_loc l);
static u64  moqcache_min_exp(const moqcache* c, usz i, usz end);
static usz  moqcache_expire_group(moqcache* c, usz i);
static void moqcache_expire(moqcache* c);

/* ===== Finding an index entry =====
 * idx orders the records by {tag, last Location}. A group is either its
 * tombstone alone or Objects alone, so the first Locations ascend too. */

/* r comes before l of tag (upto: or ends at it). */
static int moqcache_ahead(moqcache_rec r, u64 tag, moqctl_loc l, int upto) {
  if (r.tag != tag) {
    return r.tag < tag;
  }
  return upto ? !moqctl_loc_less(l, moqcache_rec_last(r))
              : moqctl_loc_less(moqcache_rec_last(r), l);
}

/* The first index entry not ahead of l (moqcache_ahead), else recs. */
usz moqcache_seek(const moqcache* c, u64 tag, moqctl_loc l, int upto) {
  usz lo = 0, hi = c->recs;
  while (lo < hi) {
    usz mid = (lo + hi) / 2;
    if (moqcache_ahead(moqcache_rec_at(c, c->idx[mid]), tag, l, upto)) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

static int moqcache_entry_ahead(
    const moqcache* c, usz i, u64 tag, moqctl_loc l) {
  return i < c->recs &&
         moqcache_ahead(moqcache_rec_at(c, c->idx[i]), tag, l, 0);
}

/* i is what moqcache_seek would find for l. */
static int moqcache_is_pos(const moqcache* c, usz i, u64 tag, moqctl_loc l) {
  return !moqcache_entry_ahead(c, i, tag, l) &&
         (i == 0 || moqcache_entry_ahead(c, i - 1, tag, l));
}

/* The index entry of tag's first record reaching cur, once the expired ones
 * are gone. The next lookup of a walk is mostly near the last one: past the
 * Object it ended at going up, and going down, where it ended past a Group
 * of one Object, two entries lower. */
usz moqcache_find(moqcache* c, u64 tag, moqctl_loc cur) {
  usz i, last;
  moqcache_expire(c);
  last = c->hint_off + 2;
  for (i = c->hint_off - 2; i != last; i++) {
    if (moqcache_is_pos(c, i, tag, cur)) {
      c->hint_off = i;
      return i;
    }
  }
  c->hint_off = moqcache_seek(c, tag, cur, 0);
  return c->hint_off;
}

/* Enters r, about to be written at off, behind any equal record. */
void moqcache_index_add(moqcache* c, moqcache_rec r, usz off) {
  usz i = moqcache_seek(c, r.tag, moqcache_rec_last(r), 1);
  for (usz k = c->recs; k > i; k--) {
    c->idx[k] = c->idx[k - 1];
  }
  c->idx[i] = (u32)off;
  c->recs++;
}

/* ===== Expiry ===== */

/* Earliest expiry of the index entries [i, end), ~0 for none. */
static u64 moqcache_min_exp(const moqcache* c, usz i, usz end) {
  u64 m = ~(u64)0;
  for (; i < end; i++) {
    m = u64_min(m, moqcache_rec_at(c, c->idx[i]).exp);
  }
  return m;
}

/* The group at index entry i, dropped with the next moqcache_squeeze when a
 * record of it expired; the entry of the next group. */
static usz moqcache_expire_group(moqcache* c, usz i) {
  moqcache_rec r   = moqcache_rec_at(c, c->idx[i]);
  usz          end = moqcache_group_end(c, r.tag, r.group);
  u64          exp = moqcache_min_exp(c, i, end);
  if (c->now < exp) {
    c->next_exp = u64_min(c->next_exp, exp);
    return end;
  }
  if (moqcache_closed(c, r.tag, r.group)) {
    moqcache_condemn(c, i, end);
  } else {
    moqcache_entomb(c, i, end);
  }
  return end;
}

/* draft-18 12.3: "Once Objects have expired from cache, their state
 * becomes unknown" -- each group holding an expired record goes (a group is
 * never cached partially). A group never received is Unknown too, so only
 * an open one, which may get more Objects, leaves a tombstone. Whatever is
 * stored expires after now, so this runs once per clock value at most. */
static void moqcache_expire(moqcache* c) {
  if (c->now < c->next_exp) {
    return;
  }
  c->next_exp = ~(u64)0;
  for (usz i = 0; i < c->recs;) {
    i = moqcache_expire_group(c, i);
  }
  moqcache_squeeze(c);
}
