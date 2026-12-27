#ifndef MOQCACHE_H
#define MOQCACHE_H

#include "app/moqt/ctl/moqctl.h"
#include "common/profile/moqt_room.h"

/** @file
 * Object cache for FETCH (draft-ietf-moq-transport-19 10.12.3) in a
 * caller-provided arena. Records {tag, group, object, len, exp} + payload are
 * packed back to back in arrival order; tag names the track incarnation,
 * so several tracks share one arena and one oldest-first eviction order.
 *
 * A record may carry an expiry clock (moqcache_append_exp, draft-18 12.3
 * MAX_CACHE_DURATION): once moqcache.now reaches it, the record's whole
 * group is dropped (its state unknown) at the next lookup -- the track's
 * newest group to a tombstone, since more of its Objects may arrive.
 *
 * Rules: a group is cached whole or not at all. An Object that finds no
 * room (bytes in the arena, or one of the MOQCACHE_MAX_RECS records) evicts
 * whole OLDEST other groups until it fits and one part in MOQCACHE_SPARE of
 * the bytes and of the records is free. The newest groups of every track
 * within its share (MOQCACHE_KEEP_ONE) and other tracks' still-open
 * (newest) groups go after all others, oldest first among them, so a track
 * of small, rare groups such as chat text outlasts the video beside it. An
 * open group counts by its first Object's arrival. A group whose own bytes
 * or records would exceed the budget (or an Object past MOQCACHE_OBJ_MAX)
 * is dropped whole and leaves a header-only tombstone, so its later Objects
 * are not cached either and FETCH reports it as an unknown range. Evicting
 * another track's still-open group likewise leaves its tombstone, kept
 * until that track moves on to a newer group, so no group is ever cached
 * partially. An arena smaller than (open tracks + 1) * MOQCACHE_HDR, or
 * MOQCACHE_MAX_RECS open tracks, may leave no room even for a tombstone;
 * the arriving group is then dropped without one.
 *
 * Lookups go through an index of the record offsets, sorted by {tag,
 * group, object} and kept in order by every change: a binary search for
 * the first step of a walk, the neighbouring entry for each later one.
 * ponytail: an eviction compacts the arena and renumbers the index in one
 * pass over the records; a dropped group's bytes wait for the next one. A
 * ring when arenas grow past a few MB. An Object of an older group is
 * cached as if it were new (it is evicted later), so the caller keeps
 * groups ascending per track.
 */

/** An eviction frees one part in this many of the arena and of the records,
 * plus the rest of the last group it takes (groups go whole), so its pass
 * over all records is shared by the Objects that fill them again. That much
 * of the oldest history is given up early: most of the arena when that last
 * group is large. */
#define MOQCACHE_SPARE 16

/** An eviction takes each track's newest groups, as many as fit one part in
 * this many of the arena and of the records, only when all other closed
 * groups are gone; a group too large for what is left of that share is
 * passed over in the count and gets no such delay. Of 1 MiB that is 16 KiB
 * or 128 Objects: 64 chat messages of 216 bytes. */
#define MOQCACHE_KEEP_ONE 64

/** All tracks together keep one part in this many, the newest tracks first:
 * 16 full shares. */
#define MOQCACHE_KEEP_ALL 4

/** Bytes of one record header (tag, group, object, exp as u64, len and an
 * index position as u32). */
#define MOQCACHE_HDR 40

/** Largest cached payload: one fetch Object (payload + framing of at most
 * 64 bytes) must fit a single 64 KiB stream round. */
#define MOQCACHE_OBJ_MAX (65536 - 64)

/** Fixed capacity: records one cache holds, all tracks, tombstones too,
 * whatever their payload sizes. It sizes the index: 4 bytes per record, 32
 * KiB per cache. 8192 records are 41 s of four audio tracks at 50 Objects/s
 * each (38 s just after an eviction). A walk is linear in the records it
 * passes, and a FETCH that finds nothing to send passes all of its track's;
 * this bounds one walk, not all the walks of one tick. */
#define MOQCACHE_MAX_RECS 8192

/** Largest Object ID a Location can carry (a 62-bit varint, draft 1.4.1):
 * an unknown range ending at a whole group names this Object. */
#define MOQCACHE_OBJ_ID_MAX 0x3FFFFFFFFFFFFFFFULL

/** Fixed capacity: Gone ranges kept (draft-ietf-moq-transport-23 7.1),
 * all tracks. An upstream FETCH answer marks Gone at a publisher's
 * restart or retention boundary (2.1.2), so it carries one such range
 * at most, and WIRED_MOQTRUN_MAX_FETCHES (8) legs run at once: 16 keeps
 * two per leg. A full table drops its oldest range, which then reads
 * Unknown again -- never a wrong answer.
 * The moqt_chat room profile (WIRED_PROFILE_MOQT_ROOM,
 * common/profile/moqt_room.h) raises it. */
#ifndef MOQCACHE_GONE_MAX
#define MOQCACHE_GONE_MAX 16
#endif

/** One Gone range [lo, hi) of tag, kept while the cache clock is below
 * exp; exp 0 (a zeroed entry) is never live. */
typedef struct {
  /** The track incarnation (moqcache records' tag). */
  u64 tag;
  /** First Location of the range. */
  moqctl_loc lo;
  /** Location right after the range. */
  moqctl_loc hi;
  /** Clock (ms) at which the range reads Unknown again. */
  u64 exp;
} moqcache_gone;

/** A FETCH object cache over one caller-owned arena.
 * views: arena=caller */
typedef struct {
  /** Caller-provided storage; must outlive the cache. Not owned. */
  u8* arena;
  usz cap;  /**< arena bytes: the budget */
  usz used; /**< bytes in use, from arena[0], waste included */
  usz recs; /**< records held, at most MOQCACHE_MAX_RECS */
  /** Bytes of used that dropped records left behind, reclaimed when the
   * arena runs short. */
  usz waste;
  /** The index entry the last lookup ended at. The next one tries it and
   * its neighbours before searching; any value is safe. */
  usz hint_off;
  /** Offsets of the recs records in arena, in the order of {tag, group,
   * object}; of two copies of one Object the first to arrive comes first. */
  u32 idx[MOQCACHE_MAX_RECS];
  /** The caller's clock (ms), set before appends and lookups. */
  u64 now;
  /** Earliest expiry of a held record, ~0 when none expires. */
  u64 next_exp;
  /** Gone ranges (moqcache_gone_add), overwritten oldest first. */
  moqcache_gone gone[MOQCACHE_GONE_MAX];
  /** Ranges added so far: the next one goes to gone[gone_at % max]. */
  usz gone_at;
} moqcache;

/** One FETCH response item at a cursor: an Object (unknown 0, payload a
 * view into the arena) or an End of Unknown Range whose last Location is
 * loc. next is the Location after the item. */
typedef struct {
  /** 1 for an End of Range (Unknown, or Gone when gone), 0 for a cached
   * Object. */
  int unknown;
  /** 1 when the range is a kept Gone range (moqcache_gone_add). */
  int gone;
  /** The Object's Location, or the unknown range's last Location. */
  moqctl_loc loc;
  /** Object payload, empty for an unknown range. A view into the arena:
   * the next append, moqcache_kill or release may move or overwrite its
   * bytes, and so may the next lookup once now has advanced (it removes
   * what expired). */
  wired_span payload;
  /** Location right after this item: where the next lookup starts. */
  moqctl_loc next;
} moqcache_item;

/** Ranges one moqcache_pick holds. */
#define MOQCACHE_PICK_MAX 4

/** The Object IDs a filtered walk stops at: those in some [lo[i], hi[i]]
 * with i < n (n 0: none). */
typedef struct {
  /** Ranges in use. */
  usz n;
  /** First Object ID of each range. */
  u64 lo[MOQCACHE_PICK_MAX];
  /** Last Object ID of each range. */
  u64 hi[MOQCACHE_PICK_MAX];
} moqcache_pick;

/** An empty cache over arena[0..cap); cap 0 caches nothing. The index
 * holds 32-bit offsets: of a larger arena the first 4 GiB are used. */
void moqcache_init(moqcache* c, u8* arena, usz cap);

/** Caches Object {group, object} of tag (rules above). */
void moqcache_append(
    moqcache* c, u64 tag, u64 group, u64 object, wired_span payload);

/** moqcache_append, the Object no longer served once now reaches exp
 * (~0: never). */
void moqcache_append_exp(
    moqcache* c, u64 tag, u64 group, u64 object, wired_span payload, u64 exp);

/** Drops tag's group, leaving its tombstone: the group reads as an
 * unknown range and takes no more Objects until the track moves on. */
void moqcache_kill(moqcache* c, u64 tag, u64 group);

/** Drops every record of tag (its publisher left). */
void moqcache_release(moqcache* c, u64 tag);

/** cur moved past Locations known not to exist (the rest of a cached
 * group), stopping at a cached Object, the next group, an unknown range
 * or end. */
moqctl_loc moqcache_skip(moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc end);

/** moqcache_skip, also past the cached Objects k does not pick. */
moqctl_loc moqcache_skip_to(
    moqcache*            c,
    u64                  tag,
    moqctl_loc           cur,
    moqctl_loc           end,
    const moqcache_pick* k);

/** Keeps {lo}..{last} (inclusive) of tag as Gone until the clock reaches
 * exp (~0: never): an upstream End of Gone Range (draft-23 7.1, 10.3).
 * A cache with no arena keeps none. */
void moqcache_gone_add(
    moqcache* c, u64 tag, moqctl_loc lo, moqctl_loc last, u64 exp);

/** The item at cur (a moqcache_skip result below end). An unknown range
 * runs to the next cached Object of cur's group, the next cached group or
 * the end of a tombstoned group, capped at end; a live Gone range at cur makes
 * it Gone to that range's end, one ahead stops it there (a cached Object stays
 * an Object). */
void moqcache_item_at(
    moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc end, moqcache_item* it);

/** The lowest Group low such that every Group of tag from low up to group
 * reads the same: all Unknown (never cached, or dropped) or all Gone. group
 * itself when that Group is cached or a Gone range begins or ends inside it.
 * It passes the dropped Groups of the stretch only. */
u64 moqcache_run_low(const moqcache* c, u64 tag, u64 group);

#endif
