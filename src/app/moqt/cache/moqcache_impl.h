#ifndef APP_MOQT_CACHE_MOQCACHE_IMPL_H
#define APP_MOQT_CACHE_MOQCACHE_IMPL_H

/* Internal to the moqcache*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "app/moqt/cache/moqcache.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* Record layout (moqcache.h): this header, then len payload bytes. A
 * tombstone (a dropped group) has len MOQCACHE_DEAD and no payload; object
 * is then the bytes behind it that its Object left, until the next
 * moqcache_squeeze. */
typedef struct {
  u64 tag;
  u64 group;
  u64 object;
  u64 exp; /* clock at which the record expires, ~0 for never */
  u32 len;
  u32 at; /* MOQCACHE_CONDEMNED for a removed record; else scratch of one
           * eviction: MOQCACHE_KEPT or MOQCACHE_OPEN (moqcache_keep), then
           * the record's index entry */
} moqcache_rec;

#define MOQCACHE_DEAD (~(u32)0)
#define MOQCACHE_CONDEMNED (~(u32)0)
#define MOQCACHE_OPEN (MOQCACHE_CONDEMNED - 1)
#define MOQCACHE_KEPT (MOQCACHE_CONDEMNED - 2)

/* The turn of an eviction in which a group with this mark goes: 0 for one
 * with none, 1 for a kept or an open one, once turn 0 did not free enough;
 * past the last turn for a removed record. */
#define MOQCACHE_TURNS 2
#define MOQCACHE_TURN(at) \
  ((u32)((at) >= MOQCACHE_KEPT) + ((at) == MOQCACHE_CONDEMNED))

/* The walks read every record they pass through these: inline, or a walk
 * costs several times as much. */

static inline moqcache_rec moqcache_rec_at(const moqcache* c, usz off) {
  moqcache_rec r;
  bytes_memcpy(&r, c->arena + off, sizeof r);
  return r;
}

static inline int moqcache_dead(moqcache_rec r) {
  return r.len == MOQCACHE_DEAD;
}

/* Bytes r needs, and those it takes up in the arena. */
static inline usz moqcache_rec_need(moqcache_rec r) {
  return MOQCACHE_HDR + (moqcache_dead(r) ? 0 : (usz)r.len);
}

static inline usz moqcache_rec_size(moqcache_rec r) {
  return MOQCACHE_HDR + (moqcache_dead(r) ? r.object : r.len);
}

/* First / last Location r stands for (a tombstone: its whole group). */
static inline moqctl_loc moqcache_rec_first(moqcache_rec r) {
  return moqctl_loc_of(r.group, moqcache_dead(r) ? 0 : r.object);
}

static inline moqctl_loc moqcache_rec_last(moqcache_rec r) {
  return moqctl_loc_of(
      r.group, moqcache_dead(r) ? MOQCACHE_OBJ_ID_MAX : r.object);
}

/* The tombstone of tag's group. */
static inline moqcache_rec moqcache_tomb(u64 tag, u64 group) {
  return (moqcache_rec){tag, group, 0, ~(u64)0, MOQCACHE_DEAD, 0};
}

/* Just past last; past a Group's last possible Object, the next Group. */
static inline moqctl_loc moqcache_after(moqctl_loc last) {
  return last.object >= MOQCACHE_OBJ_ID_MAX
             ? moqctl_loc_of(last.group + 1, 0)
             : moqctl_loc_of(last.group, last.object + 1);
}

/* r is an Object of cur's group / the Object at cur. */
static inline int moqcache_live_in(moqcache_rec r, moqctl_loc cur) {
  return r.group == cur.group && !moqcache_dead(r);
}

static inline int moqcache_is_obj(moqcache_rec r, moqctl_loc cur) {
  return moqcache_live_in(r, cur) && r.object == cur.object;
}

/* The record at index entry i when it is one of tag's; else one past every
 * Location (moqcache_no_entry). */
static inline moqcache_rec moqcache_entry(const moqcache* c, usz i, u64 tag) {
  moqcache_rec none = {tag, ~(u64)0, ~(u64)0, 0, 0, 0};
  moqcache_rec r    = i < c->recs ? moqcache_rec_at(c, c->idx[i]) : none;
  return r.tag == tag ? r : none;
}

static inline int moqcache_no_entry(moqcache_rec r) {
  return (r.group & r.object) == ~(u64)0;
}

/* ----- the index (moqcache_expire.c) ----- */

void       moqcache_index_add(moqcache* c, moqcache_rec r, usz off);
usz        moqcache_seek(const moqcache* c, u64 tag, moqctl_loc l, int upto);
usz        moqcache_find(moqcache* c, u64 tag, moqctl_loc cur);
moqctl_loc moqcache_unknown_stop(
    moqcache_rec r, moqctl_loc cur, moqctl_loc end);

/* The index entries of tag's group: [moqcache_group_at,
 * moqcache_group_end). */
static inline usz moqcache_group_at(const moqcache* c, u64 tag, u64 group) {
  return moqcache_seek(c, tag, moqctl_loc_of(group, 0), 0);
}

static inline usz moqcache_group_end(const moqcache* c, u64 tag, u64 group) {
  return moqcache_seek(c, tag, moqctl_loc_of(group, ~(u64)0), 1);
}

/* The cache holds a newer group of tag's track, so no more Objects of
 * group are to come. */
static inline int moqcache_closed(const moqcache* c, u64 tag, u64 group) {
  return !moqcache_no_entry(
      moqcache_entry(c, moqcache_group_end(c, tag, group), tag));
}

/* tag's group is a tombstone. */
static inline int moqcache_group_dead(const moqcache* c, u64 tag, u64 group) {
  moqcache_rec r = moqcache_entry(c, moqcache_group_at(c, tag, group), tag);
  return r.group == group && moqcache_dead(r);
}

/* v, its track's newest cached group, stays open once the arriving r is
 * stored: r does not start a newer group of that track. */
static inline int moqcache_stays_open(moqcache_rec v, moqcache_rec r) {
  return v.tag != r.tag || r.group <= v.group;
}

/* An eviction for r leaves v alone: it is of r's own group, or an open
 * group's tombstone, which keeps that group's later Objects out until the
 * group closes. */
static inline int moqcache_spared(moqcache_rec v, moqcache_rec r) {
  return (v.tag == r.tag && v.group == r.group) ||
         (moqcache_dead(v) & (v.at == MOQCACHE_OPEN));
}

/* r is a tombstone of low or a later group. */
static inline int moqcache_dead_from(moqcache_rec r, u64 low) {
  return moqcache_dead(r) && r.group >= low;
}

/* low raised to the first Group wholly past the state change at e; group
 * itself when e lies inside it. */
static inline u64 moqcache_edge(u64 low, moqctl_loc e, u64 group) {
  if (e.group > group) {
    return low;
  }
  return u64_max(low, u64_min(e.group + (e.object != 0), group));
}

/* ----- the arena (moqcache.c) ----- */

/* One more record, of need bytes, fits. */
static inline int moqcache_has_room(const moqcache* c, usz need) {
  return c->used + need <= c->cap && c->recs < MOQCACHE_MAX_RECS;
}

int  moqcache_whole_fits(const moqcache* c, moqcache_rec r, usz need);
void moqcache_set_at(moqcache* c, usz off, u32 at);
void moqcache_condemn(moqcache* c, usz i, usz end);
void moqcache_entomb(moqcache* c, usz i, usz end);
void moqcache_unlist(moqcache* c, usz i, usz end);
void moqcache_squeeze(moqcache* c);
void moqcache_write(moqcache* c, moqcache_rec r, const u8* p, usz len);

#endif
