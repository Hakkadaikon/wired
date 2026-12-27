#include "app/moqt/cache/moqcache_impl.h"

static int moqcache_gone_live(
    const moqcache* c, const moqcache_gone* g, u64 tag);
static int moqcache_gone_into(
    const moqcache_gone* g, moqctl_loc cur, moqctl_loc* next);
static int moqcache_gone_cut(
    const moqcache*      c,
    const moqcache_gone* g,
    u64                  tag,
    moqctl_loc           cur,
    moqctl_loc*          next);
static int moqcache_gone_at(
    const moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc* next);
static usz moqcache_gone_n(const moqcache* c);
static u64 moqcache_gone_low(const moqcache* c, u64 tag, u64 group);
static u64 moqcache_live_low(const moqcache* c, u64 tag, u64 group, u64 low);

void moqcache_item_at(
    moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc end, moqcache_item* it) {
  usz          i = moqcache_find(c, tag, cur);
  moqcache_rec r = moqcache_entry(c, i, tag);
  bytes_memset(it, 0, sizeof *it);
  if (moqcache_is_obj(r, cur)) {
    it->loc     = cur;
    it->payload = wired_span_of(c->arena + c->idx[i] + MOQCACHE_HDR, r.len);
    it->next    = moqcache_after(cur);
    return;
  }
  it->unknown = 1;
  it->next    = moqcache_unknown_stop(r, cur, end);
  it->gone    = moqcache_gone_at(c, tag, cur, &it->next);
  it->loc     = moqctl_loc_prev(it->next);
}

/* ----- Gone ranges (draft-23 7.1, 10.3) ----- */

/* g is tag's and not expired: 10.3 "The same limit applies to cached
 * Does Not Exist and Gone states", after which it is Unknown (2.1.2). */
static int moqcache_gone_live(
    const moqcache* c, const moqcache_gone* g, u64 tag) {
  return g->tag == tag && c->now < g->exp;
}

/* cur (not below g's start) lies in g: the range ends by g's end. */
static int moqcache_gone_into(
    const moqcache_gone* g, moqctl_loc cur, moqctl_loc* next) {
  if (!moqctl_loc_less(cur, g->hi)) {
    return 0;
  }
  *next = moqctl_loc_min(*next, g->hi);
  return 1;
}

/* The Unknown range at cur ending at *next, cut by g: Gone when cur lies
 * in it, else stopped where it starts ahead. */
static int moqcache_gone_cut(
    const moqcache*      c,
    const moqcache_gone* g,
    u64                  tag,
    moqctl_loc           cur,
    moqctl_loc*          next) {
  if (!moqcache_gone_live(c, g, tag)) {
    return 0;
  }
  if (moqctl_loc_less(cur, g->lo)) {
    *next = moqctl_loc_min(*next, g->lo);
    return 0;
  }
  return moqcache_gone_into(g, cur, next);
}

/* Slots of c->gone in use. */
static usz moqcache_gone_n(const moqcache* c) {
  return u64_min(c->gone_at, MOQCACHE_GONE_MAX);
}

/* 1 when the Unknown range at cur is Gone; *next cut by every range. */
static int moqcache_gone_at(
    const moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc* next) {
  int gone = 0;
  usz n    = moqcache_gone_n(c);
  for (usz i = 0; i < n; i++) {
    gone |= moqcache_gone_cut(c, &c->gone[i], tag, cur, next);
  }
  return gone;
}

void moqcache_gone_add(
    moqcache* c, u64 tag, moqctl_loc lo, moqctl_loc last, u64 exp) {
  moqcache_gone* g;
  if (!c->cap) {
    return;
  }
  g      = &c->gone[c->gone_at++ % MOQCACHE_GONE_MAX];
  g->tag = tag;
  g->lo  = lo;
  g->hi  = moqcache_after(last);
  g->exp = exp;
}

/* ----- the stretch below a Group (Descending walks) ----- */

static u64 moqcache_gone_low(const moqcache* c, u64 tag, u64 group) {
  u64 low = 0;
  usz n   = moqcache_gone_n(c);
  for (usz i = 0; i < n; i++) {
    if (moqcache_gone_live(c, &c->gone[i], tag)) {
      low = moqcache_edge(low, c->gone[i].lo, group);
      low = moqcache_edge(low, c->gone[i].hi, group);
    }
  }
  return low;
}

/* low raised above the nearest cached Group at or below group (to group
 * itself when cached): the first live record down from group's. It looks no
 * further than low, or a merge of many Gone ranges would pass the same
 * tombstones once per range. */
static u64 moqcache_live_low(const moqcache* c, u64 tag, u64 group, u64 low) {
  usz          i = moqcache_group_end(c, tag, group);
  moqcache_rec r = moqcache_entry(c, --i, tag);
  while (moqcache_dead_from(r, low)) {
    r = moqcache_entry(c, --i, tag);
  }
  return moqcache_dead(r)
             ? low
             : moqcache_edge(low, moqctl_loc_of(r.group, 1), group);
}

u64 moqcache_run_low(const moqcache* c, u64 tag, u64 group) {
  u64 low = moqcache_gone_low(c, tag, group);
  return moqcache_live_low(c, tag, group, low);
}
