#include "app/moqt/cache/moqcache.h"

#include "test.h"

/* Object cache for FETCH (draft-ietf-moq-transport-19 10.12.3): whole-
 * group, oldest-first eviction inside a fixed arena, and the response
 * items a FETCH cursor reads. A "budget" of B bytes below is an arena of
 * B payload bytes plus one MOQCACHE_HDR per record that has to fit. */

#define MC_TAG 7

static u8 mc_arena[2 * (MOQCACHE_HDR + MOQCACHE_OBJ_MAX)];
static u8 mc_payload[MOQCACHE_OBJ_MAX + 1];

static moqctl_loc mc_loc(u64 g, u64 o) {
  moqctl_loc l = {g, o};
  return l;
}

static int mc_loc_eq(moqctl_loc a, moqctl_loc b) {
  return a.group == b.group && a.object == b.object;
}

static void mc_put(moqcache* c, u64 tag, u64 g, u64 o, usz n) {
  for (usz i = 0; i < n; i++) {
    mc_payload[i] = (u8)(g * 16 + o);
  }
  moqcache_append(c, tag, g, o, wired_span_of(mc_payload, n));
}

/* 1 iff {g, o} of tag is cached. */
static int mc_has(moqcache* c, u64 tag, u64 g, u64 o) {
  moqcache_item it;
  moqcache_item_at(c, tag, mc_loc(g, o), mc_loc(g, o + 1), &it);
  return !it.unknown && mc_loc_eq(it.loc, mc_loc(g, o));
}

static void mc_init(moqcache* c, usz cap) { moqcache_init(c, mc_arena, cap); }

/* The budget holds exactly, nothing is evicted before it must be,
 * and the next Object evicts the old group whole. */
static void test_moqcache_budget_evicts_only_when_needed(void) {
  moqcache c;
  mc_init(&c, 2 * (MOQCACHE_HDR + 2));
  mc_put(&c, MC_TAG, 0, 0, 2);
  mc_put(&c, MC_TAG, 0, 1, 2);
  CHECK(c.used == c.cap);
  CHECK(mc_has(&c, MC_TAG, 0, 0) && mc_has(&c, MC_TAG, 0, 1));
  mc_put(&c, MC_TAG, 1, 0, 1);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && !mc_has(&c, MC_TAG, 0, 1));
  CHECK(mc_has(&c, MC_TAG, 1, 0));
  CHECK(c.used == MOQCACHE_HDR + 1);
}

/* The oldest whole group goes first; younger ones stay whole. */
static void test_moqcache_evicts_oldest_group(void) {
  moqcache c;
  mc_init(&c, 4 * (MOQCACHE_HDR + 1));
  mc_put(&c, MC_TAG, 0, 0, 1);
  mc_put(&c, MC_TAG, 0, 1, 1);
  mc_put(&c, MC_TAG, 1, 0, 1);
  mc_put(&c, MC_TAG, 1, 1, 1);
  mc_put(&c, MC_TAG, 2, 0, 1);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && !mc_has(&c, MC_TAG, 0, 1));
  CHECK(mc_has(&c, MC_TAG, 1, 0) && mc_has(&c, MC_TAG, 1, 1));
  CHECK(mc_has(&c, MC_TAG, 2, 0));
}

/* A group that cannot fit the budget is not cached at all, nor
 * any later Object of it. */
static void test_moqcache_group_over_budget_dropped(void) {
  moqcache c;
  mc_init(&c, 2 * MOQCACHE_HDR + 3);
  mc_put(&c, MC_TAG, 0, 0, 2);
  CHECK(mc_has(&c, MC_TAG, 0, 0));
  mc_put(&c, MC_TAG, 0, 1, 2);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && !mc_has(&c, MC_TAG, 0, 1));
  mc_put(&c, MC_TAG, 0, 2, 1);
  CHECK(!mc_has(&c, MC_TAG, 0, 2));
  mc_put(&c, MC_TAG, 1, 0, 1); /* the next group caches again */
  CHECK(mc_has(&c, MC_TAG, 1, 0));
}

/* One Object larger than the budget drops its group; its later
 * Objects stay out and the group reads as one unknown range. */
static void test_moqcache_object_over_budget(void) {
  moqcache      c;
  moqcache_item it;
  mc_init(&c, MOQCACHE_HDR + 3);
  mc_put(&c, MC_TAG, 0, 0, 4);
  mc_put(&c, MC_TAG, 0, 1, 1);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && !mc_has(&c, MC_TAG, 0, 1));
  moqcache_item_at(&c, MC_TAG, mc_loc(0, 0), mc_loc(0, 2), &it);
  CHECK(it.unknown);
  CHECK(mc_loc_eq(it.loc, mc_loc(0, 1)));
  CHECK(mc_loc_eq(it.next, mc_loc(0, 2)));
}

/* Boundary: MOQCACHE_OBJ_MAX is cached, one byte more is not. */
static void test_moqcache_obj_max(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 0, 0, MOQCACHE_OBJ_MAX);
  CHECK(mc_has(&c, MC_TAG, 0, 0));
  mc_put(&c, MC_TAG, 1, 0, MOQCACHE_OBJ_MAX + 1);
  CHECK(!mc_has(&c, MC_TAG, 1, 0));
}

/* Boundary: a cache with no arena caches nothing. */
static void test_moqcache_no_arena(void) {
  moqcache c;
  moqcache_init(&c, 0, 0);
  mc_put(&c, MC_TAG, 0, 0, 1);
  CHECK(c.used == 0);
  CHECK(!mc_has(&c, MC_TAG, 0, 0));
}

/* Tracks share one oldest-first order; release drops only its tag. */
static void test_moqcache_tags_share_arena(void) {
  moqcache c;
  mc_init(&c, 3 * (MOQCACHE_HDR + 1));
  mc_put(&c, 1, 0, 0, 1);
  mc_put(&c, 2, 0, 0, 1);
  mc_put(&c, 1, 1, 0, 1);
  mc_put(&c, 2, 1, 0, 1);
  CHECK(!mc_has(&c, 1, 0, 0));
  CHECK(mc_has(&c, 2, 0, 0) && mc_has(&c, 1, 1, 0) && mc_has(&c, 2, 1, 0));
  moqcache_release(&c, 2);
  CHECK(!mc_has(&c, 2, 0, 0) && !mc_has(&c, 2, 1, 0));
  CHECK(mc_has(&c, 1, 1, 0));
  CHECK(c.used - c.waste == MOQCACHE_HDR + 1);
}

/* Cached Objects are items with their payload, in order. */
static void test_moqcache_items_cached(void) {
  moqcache      c;
  moqcache_item it;
  moqctl_loc    end = mc_loc(0, 2);
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 0, 0, 3);
  mc_put(&c, MC_TAG, 0, 1, 1);
  moqctl_loc cur = moqcache_skip(&c, MC_TAG, mc_loc(0, 0), end);
  CHECK(mc_loc_eq(cur, mc_loc(0, 0)));
  moqcache_item_at(&c, MC_TAG, cur, end, &it);
  CHECK(!it.unknown && it.payload.n == 3 && it.payload.p[0] == 0x00);
  CHECK(mc_loc_eq(it.next, mc_loc(0, 1)));
  moqcache_item_at(&c, MC_TAG, it.next, end, &it);
  CHECK(!it.unknown && it.payload.n == 1 && it.payload.p[0] == 0x01);
  CHECK(mc_loc_eq(moqcache_skip(&c, MC_TAG, it.next, end), end));
}

/* An evicted prefix is one unknown range up to the first cached
 * group, then the cached Objects follow. */
static void test_moqcache_items_evicted_prefix(void) {
  moqcache      c;
  moqcache_item it;
  moqctl_loc    end = mc_loc(1, 2);
  mc_init(&c, 2 * (MOQCACHE_HDR + 1));
  mc_put(&c, MC_TAG, 0, 0, 1);
  mc_put(&c, MC_TAG, 0, 1, 1);
  mc_put(&c, MC_TAG, 1, 0, 1);
  mc_put(&c, MC_TAG, 1, 1, 1);
  moqctl_loc cur = moqcache_skip(&c, MC_TAG, mc_loc(0, 0), end);
  CHECK(mc_loc_eq(cur, mc_loc(0, 0)));
  moqcache_item_at(&c, MC_TAG, cur, end, &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(0, MOQCACHE_OBJ_ID_MAX)));
  CHECK(mc_loc_eq(it.next, mc_loc(1, 0)));
  moqcache_item_at(&c, MC_TAG, it.next, end, &it);
  CHECK(!it.unknown && mc_loc_eq(it.loc, mc_loc(1, 0)));
}

/* Inside a cached group a missing Object does not exist (groups are
 * cached whole): skip passes it, and stops at the next group, which was
 * never received. */
static void test_moqcache_skip_nonexistent(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 0, 0, 1);
  mc_put(&c, MC_TAG, 0, 2, 1);
  CHECK(mc_loc_eq(
      moqcache_skip(&c, MC_TAG, mc_loc(0, 1), mc_loc(0, 3)), mc_loc(0, 2)));
  CHECK(mc_loc_eq(
      moqcache_skip(&c, MC_TAG, mc_loc(0, 3), mc_loc(2, 0)), mc_loc(1, 0)));
}

/* draft-23 2.1.2: a Group never received between two cached ones is
 * Unknown, not nonexistent ("a gap ... does not by itself convey any
 * information"): skip stops at it and it is one unknown range. */
static void test_moqcache_missing_group_unknown(void) {
  moqcache      c;
  moqcache_item it;
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 0, 0, 1);
  mc_put(&c, MC_TAG, 2, 0, 1);
  moqctl_loc cur = moqcache_skip(&c, MC_TAG, mc_loc(0, 1), mc_loc(3, 0));
  CHECK(mc_loc_eq(cur, mc_loc(1, 0)));
  moqcache_item_at(&c, MC_TAG, cur, mc_loc(3, 0), &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(1, MOQCACHE_OBJ_ID_MAX)));
  CHECK(mc_loc_eq(it.next, mc_loc(2, 0)));
}

/* Nothing cached: the whole range is one unknown range. */
static void test_moqcache_items_empty(void) {
  moqcache      c;
  moqcache_item it;
  mc_init(&c, sizeof mc_arena);
  moqctl_loc cur = moqcache_skip(&c, MC_TAG, mc_loc(0, 0), mc_loc(2, 0));
  CHECK(mc_loc_eq(cur, mc_loc(0, 0)));
  moqcache_item_at(&c, MC_TAG, cur, mc_loc(2, 0), &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(1, MOQCACHE_OBJ_ID_MAX)));
  CHECK(mc_loc_eq(it.next, mc_loc(2, 0)));
}

/* A dropped group is unknown to its end, then the next group serves. */
static void test_moqcache_items_tombstone(void) {
  moqcache      c;
  moqcache_item it;
  moqctl_loc    end = mc_loc(1, 1);
  mc_init(&c, 2 * MOQCACHE_HDR + 3);
  mc_put(&c, MC_TAG, 0, 0, 2);
  mc_put(&c, MC_TAG, 0, 1, 2);
  mc_put(&c, MC_TAG, 1, 0, 1);
  moqcache_item_at(&c, MC_TAG, mc_loc(0, 0), end, &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(0, MOQCACHE_OBJ_ID_MAX)));
  CHECK(mc_loc_eq(it.next, mc_loc(1, 0)));
  CHECK(mc_loc_eq(moqcache_skip(&c, MC_TAG, it.next, end), mc_loc(1, 0)));
  moqcache_item_at(&c, MC_TAG, it.next, end, &it);
  CHECK(!it.unknown && mc_loc_eq(it.loc, mc_loc(1, 0)));
}

/* Another track's open group picked for eviction becomes a tombstone:
 * its later Objects stay out (never a partial group), and a cursor inside
 * it only moves forward. */
static void test_moqcache_evicted_open_group_dead(void) {
  moqcache      c;
  moqcache_item it;
  mc_init(&c, 3 * (MOQCACHE_HDR + 1));
  mc_put(&c, 1, 0, 0, 1);
  mc_put(&c, 2, 0, 0, 1);
  mc_put(&c, 1, 0, 1, 1);
  mc_put(&c, 2, 0, 1, 1); /* evicts track 1's open group 0 */
  CHECK(mc_has(&c, 2, 0, 0) && mc_has(&c, 2, 0, 1));
  mc_put(&c, 1, 0, 2, 1);
  CHECK(!mc_has(&c, 1, 0, 0) && !mc_has(&c, 1, 0, 1));
  CHECK(!mc_has(&c, 1, 0, 2));
  moqcache_item_at(&c, 1, mc_loc(0, 1), mc_loc(0, 3), &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(0, 2)));
  CHECK(mc_loc_eq(it.next, mc_loc(0, 3)));
  CHECK(c.used <= c.cap);
}

/* An open group's tombstone is kept while its group is open; when it
 * leaves no room, the arriving Object's own group is dropped whole
 * instead of writing past the arena. */
static void test_moqcache_open_tombstone_kept(void) {
  moqcache c;
  mc_init(&c, 2 * MOQCACHE_HDR + 1);
  mc_put(&c, 1, 0, 0, 1);
  mc_put(&c, 2, 0, 0, 0);
  mc_put(&c, 1, 0, 1, 0); /* track 2's group 0 dies, track 1's no fit */
  CHECK(c.used <= c.cap);
  CHECK(!mc_has(&c, 1, 0, 0) && !mc_has(&c, 1, 0, 1));
  mc_put(&c, 2, 0, 1, 0);
  CHECK(!mc_has(&c, 2, 0, 1));
  CHECK(c.used <= c.cap);
}

/* A forward walk over one tag (interleaved with another) returns every
 * Object in order, and resumes past the records it already passed; a
 * walk restarted from the beginning is served the same. */
static void test_moqcache_walk_resumes(void) {
  moqcache      c;
  moqcache_item it;
  moqctl_loc    end = mc_loc(3, 0);
  mc_init(&c, sizeof mc_arena);
  for (u64 g = 0; g < 3; g++) {
    for (u64 o = 0; o < 2; o++) {
      mc_put(&c, 2, g, o, 1);
      mc_put(&c, MC_TAG, g, o, 1);
    }
  }
  for (int pass = 0; pass < 2; pass++) {
    u64 n = 0;
    for (moqctl_loc cur = moqcache_skip(&c, MC_TAG, mc_loc(0, 0), end);
         moqctl_loc_less(cur, end);
         cur = moqcache_skip(&c, MC_TAG, it.next, end)) {
      moqcache_item it2;
      moqcache_item_at(&c, 2, cur, end, &it2); /* the other tag in between */
      CHECK(!it2.unknown && it2.payload.p[0] == (u8)(n / 2 * 16 + n % 2));
      moqcache_item_at(&c, MC_TAG, cur, end, &it);
      CHECK(!it.unknown && it.payload.p[0] == (u8)(n / 2 * 16 + n % 2));
      n++;
    }
    CHECK(n == 6);
    CHECK(c.hint_off > 0);
  }
}

/* Eviction slides the records down: a lookup that was resumable before
 * is served from the moved records, never a stale offset. */
static void test_moqcache_evict_drops_resume(void) {
  moqcache      c;
  moqcache_item it;
  mc_init(&c, 4 * (MOQCACHE_HDR + 1));
  mc_put(&c, MC_TAG, 0, 0, 1);
  mc_put(&c, MC_TAG, 0, 1, 1);
  mc_put(&c, MC_TAG, 1, 0, 1);
  mc_put(&c, MC_TAG, 1, 1, 1);
  moqcache_item_at(&c, MC_TAG, mc_loc(1, 0), mc_loc(2, 0), &it);
  mc_put(&c, MC_TAG, 2, 0, 1); /* evicts group 0 */
  moqcache_item_at(&c, MC_TAG, mc_loc(1, 0), mc_loc(2, 0), &it);
  CHECK(!it.unknown && mc_loc_eq(it.loc, mc_loc(1, 0)));
  CHECK(!it.unknown && it.payload.p[0] == 0x10);
}

/* ===== Gone ranges (draft-23 7.1, 10.3) ===== */

/* The item of MC_TAG at {g, o} up to end: kind 0 an Object, 1 Unknown,
 * 2 Gone; *next where the item stops. */
static int mc_kind(
    moqcache* c, u64 g, u64 o, moqctl_loc end, moqctl_loc* next) {
  moqcache_item it;
  moqcache_item_at(c, MC_TAG, mc_loc(g, o), end, &it);
  *next = it.next;
  CHECK(mc_loc_eq(it.loc, it.unknown ? moqctl_loc_prev(it.next) : it.loc));
  return it.unknown ? 1 + (it.gone != 0) : 0;
}

/* A Gone range {2, 0}..{2, 5} inside an Unknown stretch {1, 0}..{3, max}:
 * the Unknown range before it stops where it starts, a cursor at or
 * inside it reads Gone up to its end, Unknown again after it; another
 * track and a cached Object (7.1: an Object received later is cached and
 * served) are not Gone. */
static void test_moqcache_gone_partial(void) {
  moqcache      c;
  moqcache_item it;
  moqctl_loc    n;
  moqctl_loc    end = mc_loc(4, 0);
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 4, 0, 1);
  moqcache_gone_add(&c, MC_TAG, mc_loc(2, 0), mc_loc(2, 5), ~(u64)0);
  moqcache_gone_add(&c, MC_TAG, mc_loc(4, 0), mc_loc(4, 0), ~(u64)0);
  CHECK(mc_kind(&c, 1, 0, end, &n) == 1 && mc_loc_eq(n, mc_loc(2, 0)));
  CHECK(mc_kind(&c, 2, 0, end, &n) == 2 && mc_loc_eq(n, mc_loc(2, 6)));
  CHECK(mc_kind(&c, 2, 3, end, &n) == 2 && mc_loc_eq(n, mc_loc(2, 6)));
  CHECK(mc_kind(&c, 2, 3, mc_loc(2, 4), &n) == 2 && mc_loc_eq(n, mc_loc(2, 4)));
  CHECK(mc_kind(&c, 2, 6, end, &n) == 1 && mc_loc_eq(n, mc_loc(4, 0)));
  CHECK(mc_kind(&c, 4, 0, mc_loc(4, 1), &n) == 0);
  moqcache_item_at(&c, MC_TAG + 1, mc_loc(2, 0), end, &it);
  CHECK(it.unknown && !it.gone);
}

/* A range ending at a Group's last possible Object takes the whole Group:
 * the next item starts the next Group. */
static void test_moqcache_gone_whole_group(void) {
  moqcache   c;
  moqctl_loc n;
  mc_init(&c, sizeof mc_arena);
  moqcache_gone_add(
      &c, MC_TAG, mc_loc(2, 0), mc_loc(2, MOQCACHE_OBJ_ID_MAX), ~(u64)0);
  CHECK(mc_kind(&c, 2, 0, mc_loc(5, 0), &n) == 2 && mc_loc_eq(n, mc_loc(3, 0)));
}

/* 10.3: "The same limit applies to cached Does Not Exist and Gone
 * states" -- at its expiry the range reads Unknown again (2.1.2). */
static void test_moqcache_gone_expires(void) {
  moqcache   c;
  moqctl_loc n;
  mc_init(&c, sizeof mc_arena);
  c.now = 100;
  moqcache_gone_add(&c, MC_TAG, mc_loc(1, 0), mc_loc(1, 3), 200);
  c.now = 199;
  CHECK(mc_kind(&c, 1, 0, mc_loc(2, 0), &n) == 2);
  c.now = 200;
  CHECK(mc_kind(&c, 1, 0, mc_loc(2, 0), &n) == 1 && mc_loc_eq(n, mc_loc(2, 0)));
}

/* A full table drops its oldest range, which reads Unknown again -- never
 * a wrong answer; a cache with no arena keeps none. */
static void test_moqcache_gone_full(void) {
  moqcache   c;
  moqctl_loc n;
  mc_init(&c, sizeof mc_arena);
  for (u64 g = 0; g <= MOQCACHE_GONE_MAX; g++) {
    moqcache_gone_add(&c, MC_TAG, mc_loc(g, 0), mc_loc(g, 0), ~(u64)0);
  }
  CHECK(mc_kind(&c, 0, 0, mc_loc(0, 1), &n) == 1);
  CHECK(mc_kind(&c, 1, 0, mc_loc(1, 1), &n) == 2);
  CHECK(mc_kind(&c, MOQCACHE_GONE_MAX, 0, mc_loc(99, 0), &n) == 2);
  mc_init(&c, 0);
  moqcache_gone_add(&c, MC_TAG, mc_loc(1, 0), mc_loc(1, 0), ~(u64)0);
  CHECK(mc_kind(&c, 1, 0, mc_loc(1, 1), &n) == 1);
}

/* Records in the arena, those already removed but not yet reclaimed left
 * out. */
static usz mc_count(const moqcache* c) {
  usz n = 0;
  for (usz off = 0; off < c->used;
       off += moqcache_rec_size(moqcache_rec_at(c, off))) {
    n += moqcache_rec_at(c, off).at != MOQCACHE_CONDEMNED;
  }
  return n;
}

/* Groups [from, to) of tag, one empty Object each. */
static void mc_put_groups(moqcache* c, u64 tag, u64 from, u64 to) {
  for (u64 g = from; g < to; g++) {
    mc_put(c, tag, g, 0, 0);
  }
}

/* Room for one empty Object more than the records a cache holds. */
static u8 mc_recs_arena[(MOQCACHE_MAX_RECS + 1) * MOQCACHE_HDR];

/* Records one eviction frees at least, when older groups hold that many. */
#define MC_BATCH (MOQCACHE_MAX_RECS / 16)

/* Records of the share a track keeps in an eviction, and Objects of 100
 * bytes in its bytes when the arena has 1 MiB. */
#define MC_KEEP (MOQCACHE_MAX_RECS / MOQCACHE_KEEP_ONE)
#define MC_KEEP100 ((1 << 20) / MOQCACHE_KEEP_ONE / (MOQCACHE_HDR + 100))

/* With bytes to spare, MOQCACHE_MAX_RECS records are all kept; one more
 * evicts the oldest groups whole, as running out of bytes does: a sixteenth
 * of the records at once, so the next Objects cost no eviction. */
static void test_moqcache_max_recs_evicts_oldest(void) {
  moqcache c;
  moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
  mc_put(&c, MC_TAG, 0, 0, 0);
  mc_put(&c, MC_TAG, 0, 1, 0);
  mc_put_groups(&c, MC_TAG, 1, MOQCACHE_MAX_RECS - 1);
  CHECK(c.recs == MOQCACHE_MAX_RECS && mc_count(&c) == c.recs);
  CHECK(c.used + MOQCACHE_HDR <= c.cap && mc_has(&c, MC_TAG, 0, 0));
  mc_put(&c, MC_TAG, MOQCACHE_MAX_RECS - 1, 0, 0);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && !mc_has(&c, MC_TAG, 0, 1));
  /* Group 0 has two records, the others one. */
  CHECK(!mc_has(&c, MC_TAG, MC_BATCH - 2, 0));
  CHECK(mc_has(&c, MC_TAG, MC_BATCH - 1, 0));
  CHECK(mc_has(&c, MC_TAG, MOQCACHE_MAX_RECS - 1, 0));
  CHECK(c.recs == MOQCACHE_MAX_RECS - MC_BATCH + 1 && mc_count(&c) == c.recs);
}

/* The same for bytes: an Object that fits once one group went still frees a
 * sixteenth of the arena. */
static void test_moqcache_bytes_evict_in_batches(void) {
  moqcache c;
  mc_init(&c, 64 * (MOQCACHE_HDR + 100));
  for (u64 g = 0; g < 64; g++) {
    mc_put(&c, MC_TAG, g, 0, 100);
  }
  CHECK(c.used == c.cap && mc_has(&c, MC_TAG, 0, 0));
  mc_put(&c, MC_TAG, 64, 0, 0);
  CHECK(!mc_has(&c, MC_TAG, 3, 0) && mc_has(&c, MC_TAG, 4, 0));
  CHECK(mc_has(&c, MC_TAG, 64, 0) && c.recs == 61);
}

/* Groups go whole, so the last one an eviction takes may free far more than
 * a sixteenth: here a group of half the arena behind a small one. */
static void test_moqcache_evicts_last_group_whole(void) {
  moqcache c;
  mc_init(&c, 64 * (MOQCACHE_HDR + 100));
  mc_put(&c, MC_TAG, 1, 0, 100);
  for (u64 o = 0; o < 32; o++) {
    mc_put(&c, MC_TAG, 2, o, 100);
  }
  for (u64 g = 3; g < 34; g++) {
    mc_put(&c, MC_TAG, g, 0, 100);
  }
  CHECK(c.used == c.cap && c.recs == 64);
  mc_put(&c, MC_TAG, 34, 0, 0);
  CHECK(!mc_has(&c, MC_TAG, 1, 0) && !mc_has(&c, MC_TAG, 2, 31));
  CHECK(mc_has(&c, MC_TAG, 3, 0) && mc_has(&c, MC_TAG, 34, 0));
  CHECK(c.recs == 32);
}

/* mc_put of an empty Object; 1 when it found no room, which costs one pass
 * over all records (moqcache_squeeze). */
static usz mc_put_passes(moqcache* c, u64 tag, u64 g, u64 o) {
  usz full = !moqcache_has_room(c, MOQCACHE_HDR);
  mc_put(c, tag, g, o, 0);
  return full;
}

/* A burst into a full cache shares its passes: each frees MC_BATCH records
 * for the Objects after it. */
static void test_moqcache_burst_squeezes(void) {
  moqcache c;
  usz      passes = 0;
  moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
  mc_put_groups(&c, MC_TAG, 0, MOQCACHE_MAX_RECS);
  for (u64 o = 0; o < MOQCACHE_MAX_RECS - 2; o++) {
    passes += mc_put_passes(&c, MC_TAG + 1, 0, o);
  }
  CHECK(passes > 0 && passes <= MOQCACHE_MAX_RECS / MC_BATCH);
  CHECK(mc_has(&c, MC_TAG + 1, 0, 0));
}

static u8 mc_mib_arena[1 << 20];

/* Live records of tag's group, ~0 when it is a tombstone. */
static usz mc_group_recs(const moqcache* c, u64 tag, u64 group) {
  usz n = 0;
  for (usz off = 0; off < c->used;
       off += moqcache_rec_size(moqcache_rec_at(c, off))) {
    moqcache_rec r = moqcache_rec_at(c, off);
    if (r.at != MOQCACHE_CONDEMNED && r.tag == tag && r.group == group) {
      n = moqcache_dead(r) ? ~(usz)0 : n + 1;
    }
  }
  return n;
}

/* Groups from..from + n of tag, each 100 Objects of 491 bytes: video. */
static void mc_video(moqcache* c, u64 tag, u64 from, u64 n) {
  for (u64 i = 0; i < 100 * n; i++) {
    mc_put(c, tag, from + i / 100, i % 100, 491);
  }
}

/* Chat text of one track outlasts any amount of video beside it, also when
 * a large attachment came between two messages: the attachment goes as the
 * oldest large group. The video keeps being cached. */
static void test_moqcache_small_track_outlasts_video(void) {
  moqcache c;
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 g = 0; g < 64; g++) {
    mc_put(&c, MC_TAG, g, 0, 100);
  }
  for (u64 o = 0; o < 14; o++) {
    mc_put(&c, MC_TAG, 64, o, 15 * 1024);
  }
  CHECK(mc_has(&c, MC_TAG, 64, 0));
  mc_put(&c, MC_TAG, 65, 0, 100);
  mc_video(&c, MC_TAG + 1, 0, 200);
  for (u64 g = 0; g < 66; g++) {
    CHECK(mc_has(&c, MC_TAG, g, 0) == (g != 64));
  }
  CHECK(mc_has(&c, MC_TAG + 1, 199, 0) && mc_has(&c, MC_TAG + 1, 190, 99));
}

/* 16 tracks of 64 groups of 256 bytes: every share there is. */
static void mc_full_shares(moqcache* c) {
  moqcache_init(c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 t = 0; t < 16; t++) {
    for (u64 g = 0; g < 64; g++) {
      mc_put(c, MC_TAG + 10 + t, g, 0, 256 - MOQCACHE_HDR);
    }
  }
}

/* What the tracks keep gives way before a live track's newest group does:
 * one group of 1000 KiB, and three tracks' open groups of 294 KiB. */
static void test_moqcache_newest_groups_before_shares(void) {
  moqcache c;
  mc_full_shares(&c);
  for (u64 i = 0; i < 300; i++) {
    mc_put(&c, MC_TAG, i / 100, i % 100, 10 * 1024 - MOQCACHE_HDR);
  }
  CHECK(mc_group_recs(&c, MC_TAG, 2) == 100);
  mc_full_shares(&c);
  for (u64 i = 0; i < 5 * 30 * 3; i++) {
    mc_put(&c, MC_TAG + i % 3, i / 90, i / 3 % 30, 10000);
  }
  for (u64 t = 0; t < 3; t++) {
    CHECK(mc_group_recs(&c, MC_TAG + t, 4) == 30);
  }
}

/* The texts cached of tracks tracks that send 64 in turn, one Group of 256
 * bytes each. */
static usz mc_texts_after(moqcache* c, u64 tracks) {
  usz n = 0;
  for (u64 i = 0; i < 64 * tracks; i++) {
    mc_put(c, MC_TAG + 50 + i % tracks, i / tracks, 0, 256 - MOQCACHE_HDR);
  }
  for (u64 i = 0; i < 64 * tracks; i++) {
    n += (usz)mc_has(c, MC_TAG + 50 + i % tracks, i / tracks, 0);
  }
  return n;
}

/* A track's newest group that gets no Object any more is no better than an
 * old one, though nothing closes it: texts sent after it all stay. 9 tracks
 * of one group each, 960 KiB, then one group of 1 MB. */
static void test_moqcache_idle_open_groups_go(void) {
  moqcache c;
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 i = 0; i < 9 * 11; i++) {
    mc_put(&c, MC_TAG + i / 11, 0, i % 11, 9900);
  }
  CHECK(mc_texts_after(&c, 12) == 64 * 12);
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 i = 0; i < 16; i++) {
    mc_put(&c, MC_TAG, 0, i, 62500);
  }
  CHECK(mc_texts_after(&c, 4) == 64 * 4);
}

/* Boundary of a track's share: its newest groups that fit it stay, the one
 * before them goes. */
static void test_moqcache_keeps_one_share(void) {
  moqcache c;
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 g = 0; g < 2 * MC_KEEP100; g++) {
    mc_put(&c, MC_TAG, g, 0, 100);
  }
  mc_video(&c, MC_TAG + 1, 0, 40);
  CHECK(!mc_has(&c, MC_TAG, MC_KEEP100 - 1, 0));
  CHECK(mc_has(&c, MC_TAG, MC_KEEP100, 0));
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  mc_put_groups(&c, MC_TAG, 0, 2 * MC_KEEP);
  mc_video(&c, MC_TAG + 1, 0, 40);
  CHECK(!mc_has(&c, MC_TAG, MC_KEEP - 1, 0) && mc_has(&c, MC_TAG, MC_KEEP, 0));
}

/* All tracks together keep a quarter, so many small tracks cannot keep the
 * others out: of 40 full shares the 16 newest tracks' stay. */
static void test_moqcache_keeps_a_quarter(void) {
  moqcache c;
  usz      n = MOQCACHE_KEEP_ONE / MOQCACHE_KEEP_ALL, held = 0;
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  for (u64 t = 0; t < 40; t++) {
    mc_put_groups(&c, MC_TAG + t, 0, MC_KEEP);
  }
  mc_video(&c, MC_TAG - 1, 0, 40);
  for (u64 t = 0; t < 40; t++) {
    held += (usz)mc_has(&c, MC_TAG + t, 0, 0);
  }
  CHECK(held == n && mc_has(&c, MC_TAG + 40 - n, 0, 0));
  CHECK(mc_has(&c, MC_TAG - 1, 39, 99) && mc_has(&c, MC_TAG - 1, 30, 0));
}

/* The costliest refill: a group that holds all but 128 records gets one more
 * Object each time another track's groups have filled the rest. A pass then
 * frees less than MC_BATCH, but each leaves the group one record larger, so
 * after 128 of them it no longer fits and is dropped. */
static void test_moqcache_refill_squeezes(void) {
  moqcache c;
  usz      passes = 0;
  u64      o = 0, g = 0;
  moqcache_init(&c, mc_mib_arena, sizeof mc_mib_arena);
  while (o < MOQCACHE_MAX_RECS - 128) {
    mc_put(&c, MC_TAG, 1, o++, 88);
  }
  for (usz i = 0; i < 2 * MOQCACHE_MAX_RECS; i++) {
    if (moqcache_has_room(&c, MOQCACHE_HDR)) {
      mc_put(&c, MC_TAG + 1, ++g, 0, 0);
    } else if (!moqcache_group_dead(&c, MC_TAG, 1)) {
      passes += mc_put_passes(&c, MC_TAG, 1, o++);
    }
  }
  CHECK(passes > 64 && passes <= 128);
  CHECK(moqcache_group_dead(&c, MC_TAG, 1));
}

/* MOQCACHE_MAX_RECS open groups' tombstones leave no room: an Object of one
 * more track is not cached. Once a track moves on, its tombstone goes. */
static void test_moqcache_all_records_pinned(void) {
  moqcache c;
  moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
  for (u64 t = 0; t < MOQCACHE_MAX_RECS; t++) {
    moqcache_kill(&c, t, 1);
  }
  CHECK(c.recs == MOQCACHE_MAX_RECS);
  mc_put(&c, MOQCACHE_MAX_RECS, 1, 0, 0);
  CHECK(!mc_has(&c, MOQCACHE_MAX_RECS, 1, 0));
  mc_put(&c, 5, 1, 0, 0);
  CHECK(!mc_has(&c, 5, 1, 0) && c.recs == MOQCACHE_MAX_RECS);
  mc_put(&c, 5, 2, 0, 0);
  CHECK(mc_has(&c, 5, 2, 0) && mc_count(&c) == MOQCACHE_MAX_RECS);
}

/* A dropped group's tombstone keeps the group's place in the eviction order:
 * it goes before the groups that arrived after it. */
static void test_moqcache_kill_keeps_place(void) {
  moqcache c;
  mc_init(&c, 4 * (MOQCACHE_HDR + 1));
  mc_put(&c, MC_TAG, 1, 0, 1);
  mc_put(&c, MC_TAG, 2, 0, 1);
  mc_put(&c, MC_TAG, 3, 0, 1);
  moqcache_kill(&c, MC_TAG, 1);
  mc_put(&c, MC_TAG, 4, 0, 1);
  CHECK(!mc_has(&c, MC_TAG, 1, 0) && c.recs == 4);
  mc_put(&c, MC_TAG, 5, 0, 1);
  CHECK(mc_has(&c, MC_TAG, 2, 0) && mc_has(&c, MC_TAG, 3, 0));
  CHECK(mc_has(&c, MC_TAG, 4, 0) && mc_has(&c, MC_TAG, 5, 0));
  CHECK(c.recs == 4 && mc_count(&c) == 4);
}

/* draft-18 12.3: an Object already expired on arrival is not stored for the
 * next lookup to remove; its group is Unknown. */
static void test_moqcache_expired_on_arrival(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  c.now = 7;
  moqcache_append_exp(&c, MC_TAG, 1, 0, wired_span_of(mc_payload, 1), 7);
  CHECK(c.next_exp == ~(u64)0 && c.recs == 1);
  mc_put(&c, MC_TAG, 1, 1, 1);
  CHECK(!mc_has(&c, MC_TAG, 1, 0) && !mc_has(&c, MC_TAG, 1, 1));
}

/* A group of more records than the cache holds is dropped whole, like one
 * of too many bytes; the next group caches again. */
static void test_moqcache_max_recs_one_group(void) {
  moqcache c;
  moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
  for (u64 o = 0; o < MOQCACHE_MAX_RECS; o++) {
    mc_put(&c, MC_TAG, 0, o, 0);
  }
  CHECK(mc_has(&c, MC_TAG, 0, 0) && c.recs == MOQCACHE_MAX_RECS);
  mc_put(&c, MC_TAG, 0, MOQCACHE_MAX_RECS, 0);
  CHECK(!mc_has(&c, MC_TAG, 0, 0) && c.recs == 1 && mc_count(&c) == 1);
  mc_put(&c, MC_TAG, 0, MOQCACHE_MAX_RECS + 1, 0);
  CHECK(!mc_has(&c, MC_TAG, 0, MOQCACHE_MAX_RECS + 1));
  mc_put(&c, MC_TAG, 1, 0, 0);
  CHECK(mc_has(&c, MC_TAG, 1, 0));
}

/* Another track's open group of two Objects, the oldest here, stays while
 * closed groups make the room. Once a group needs the room of all others it
 * gives way to its tombstone, which stays. */
static void test_moqcache_max_recs_open_group(void) {
  moqcache c;
  u64      last = MOQCACHE_MAX_RECS - 1;
  moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
  mc_put(&c, MC_TAG + 1, 5, 0, 0);
  mc_put(&c, MC_TAG + 1, 5, 1, 0);
  mc_put_groups(&c, MC_TAG, 0, last - 1);
  CHECK(c.recs == MOQCACHE_MAX_RECS);
  mc_put(&c, MC_TAG, last - 1, 0, 0);
  CHECK(mc_has(&c, MC_TAG + 1, 5, 0));
  CHECK(
      !mc_has(&c, MC_TAG, MC_BATCH - 1, 0) && mc_has(&c, MC_TAG, MC_BATCH, 0));
  CHECK(c.recs == MOQCACHE_MAX_RECS - MC_BATCH + 1);
  for (u64 o = 0; o < MOQCACHE_MAX_RECS - 1; o++) {
    mc_put(&c, MC_TAG, last, o, 0);
  }
  CHECK(mc_has(&c, MC_TAG, last, 0) && !mc_has(&c, MC_TAG + 1, 5, 0));
  CHECK(c.recs == MOQCACHE_MAX_RECS);
  mc_put(&c, MC_TAG + 1, 5, 2, 0);
  CHECK(!mc_has(&c, MC_TAG + 1, 5, 2) && mc_count(&c) == c.recs);
  moqcache_release(&c, MC_TAG);
  CHECK(c.recs == 1 && mc_count(&c) == 1);
}

/* A group is held whole or not at all: over a random run of Objects of
 * three tracks -- continued groups, new groups, evictions, a group too big
 * to keep -- the group just stored to holds every Object put into it or is
 * a tombstone, and the track's group before it holds all of its or none. */
static void test_moqcache_groups_stay_whole(void) {
  static u8 arena[6000];
  moqcache  c;
  u32       rng  = 0x6d656d6f;
  usz       n[3] = {0}, prev[3] = {0}, whole = 0;
  u64       g[3] = {1, 1, 1};
  moqcache_init(&c, arena, sizeof arena);
  for (usz i = 0; i < 4000; i++) {
    usz t, now, before;
    rng = rng * 1664525u + 1013904223u;
    t   = (rng >> 28) % 3;
    if ((rng >> 20) % 5 == 0) {
      g[t]++;
      prev[t] = n[t];
      n[t]    = 0;
    }
    mc_put(&c, 20 + t, g[t], i, (rng >> 8) % 700);
    n[t]++;
    now    = mc_group_recs(&c, 20 + t, g[t]);
    before = mc_group_recs(&c, 20 + t, g[t] - 1);
    CHECK(now == n[t] || now == ~(usz)0);
    CHECK(before == prev[t] || before == 0 || before == ~(usz)0);
    CHECK(c.recs == mc_count(&c));
    whole += now == n[t] && n[t] > 1;
  }
  CHECK(whole > 1000);
}

/* The stretch below a Group stops above the next cached Group of the
 * track, is that Group itself when cached, and stops where a Gone range
 * {12, 3}..{15, max} begins or ends. */
static void test_moqcache_run_low(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  CHECK(moqcache_run_low(&c, MC_TAG, MOQCACHE_OBJ_ID_MAX) == 0);
  mc_put(&c, MC_TAG, 5, 0, 1);
  mc_put(&c, MC_TAG + 1, 7, 0, 1);
  mc_put(&c, MC_TAG, 9, 0, 1);
  CHECK(moqcache_run_low(&c, MC_TAG, MOQCACHE_OBJ_ID_MAX) == 10);
  CHECK(moqcache_run_low(&c, MC_TAG, 9) == 9);
  CHECK(moqcache_run_low(&c, MC_TAG, 8) == 6);
  CHECK(moqcache_run_low(&c, MC_TAG, 4) == 0);
  moqcache_gone_add(
      &c, MC_TAG, mc_loc(12, 3), mc_loc(15, MOQCACHE_OBJ_ID_MAX), ~(u64)0);
  CHECK(moqcache_run_low(&c, MC_TAG, 20) == 16);
  CHECK(moqcache_run_low(&c, MC_TAG, 15) == 13);
  CHECK(moqcache_run_low(&c, MC_TAG, 12) == 12);
  CHECK(moqcache_run_low(&c, MC_TAG, 11) == 10);
  moqcache_kill(&c, MC_TAG, 9); /* reads Unknown like the Groups around it */
  CHECK(moqcache_run_low(&c, MC_TAG, 9) == 6);
}

/* An unknown range inside a cached Group runs to that Group's next cached
 * Object, however far its ID. */
static void test_moqcache_hole_is_one_item(void) {
  moqcache      c;
  moqcache_item it;
  u64           far = 1ULL << 40;
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 1, 0, 1);
  mc_put(&c, MC_TAG, 1, far, 1);
  moqcache_item_at(&c, MC_TAG, mc_loc(1, 1), mc_loc(2, 0), &it);
  CHECK(it.unknown && mc_loc_eq(it.loc, mc_loc(1, far - 1)));
  CHECK(mc_loc_eq(it.next, mc_loc(1, far)));
  moqcache_item_at(&c, MC_TAG, mc_loc(1, 1), mc_loc(1, 9), &it);
  CHECK(it.unknown && mc_loc_eq(it.next, mc_loc(1, 9)));
}

/* ----- the index against a plain scan of the arena ----- */

/* r is one of tag's still held. */
static int mcs_of(moqcache_rec r, u64 tag) {
  return r.tag == tag && r.at != MOQCACHE_CONDEMNED;
}

/* The record of tag that comes first by Location among those reaching cur
 * (of two copies the first to arrive), else c->used. */
static usz mcs_scan(const moqcache* c, u64 tag, moqctl_loc cur) {
  usz        best = c->used;
  moqctl_loc low  = {0, 0};
  for (usz off = 0; off < c->used;
       off += moqcache_rec_size(moqcache_rec_at(c, off))) {
    moqcache_rec r    = moqcache_rec_at(c, off);
    moqctl_loc   last = moqcache_rec_last(r);
    if (mcs_of(r, tag) && !moqctl_loc_less(last, cur) &&
        (best == c->used || moqctl_loc_less(last, low))) {
      best = off;
      low  = last;
    }
  }
  return best;
}

/* The Gone ranges added, newest overwriting oldest: what the cache should
 * know, kept apart from its own table. */
typedef struct {
  u64        tag, exp;
  moqctl_loc lo, last;
} mcs_gone;

static mcs_gone g_mcs_gone[MOQCACHE_GONE_MAX];
static usz      g_mcs_gone_n;

static void mcs_gone_put(moqcache* c, mcs_gone g) {
  g_mcs_gone[g_mcs_gone_n++ % MOQCACHE_GONE_MAX] = g;
  moqcache_gone_add(c, g.tag, g.lo, g.last, g.exp);
}

/* The Location after l: Object IDs end at 2^62 - 1. */
static moqctl_loc mcs_after(moqctl_loc l) {
  return l.object == 0x3FFFFFFFFFFFFFFFULL ? mc_loc(l.group + 1, 0)
                                           : mc_loc(l.group, l.object + 1);
}

/* 1 when cur lies in a live Gone range; *next moved down to the nearest
 * start or end of one past cur. */
static int mcs_gone_at(
    const moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc* next) {
  int in = 0;
  for (usz i = 0; i < MOQCACHE_GONE_MAX; i++) {
    const mcs_gone* g = &g_mcs_gone[i];
    if (g->tag != tag || g->exp <= c->now || moqctl_loc_less(g->last, cur)) {
      continue;
    }
    if (moqctl_loc_less(cur, g->lo)) {
      *next = moqctl_loc_min(*next, g->lo);
    } else {
      in    = 1;
      *next = moqctl_loc_min(*next, mcs_after(g->last));
    }
  }
  return in;
}

/* The record found covers cur itself (an Object at it, or a tombstone). */
static int mcs_holds(const moqcache* c, usz off, moqctl_loc cur) {
  return off < c->used &&
         !moqctl_loc_less(cur, moqcache_rec_first(moqcache_rec_at(c, off)));
}

static int mcs_live_in(const moqcache* c, usz off, u64 group) {
  return off < c->used && moqcache_rec_at(c, off).group == group &&
         !moqcache_dead(moqcache_rec_at(c, off));
}

static moqctl_loc mcs_skip(
    const moqcache* c, u64 tag, moqctl_loc cur, moqctl_loc end) {
  usz off = mcs_scan(c, tag, cur);
  if (mcs_holds(c, off, cur) ||
      !mcs_live_in(c, mcs_scan(c, tag, mc_loc(cur.group, 0)), cur.group)) {
    return cur;
  }
  end = moqctl_loc_min(end, mc_loc(cur.group + 1, 0));
  return off == c->used
             ? end
             : moqctl_loc_min(moqcache_rec_first(moqcache_rec_at(c, off)), end);
}

/* The end of the unknown range at cur, off the scan's record. */
static moqctl_loc mcs_stop(
    const moqcache* c, usz off, moqctl_loc cur, moqctl_loc end) {
  moqcache_rec r;
  if (off == c->used) {
    return end;
  }
  r = moqcache_rec_at(c, off);
  if (mcs_live_in(c, off, cur.group)) {
    return moqctl_loc_min(mc_loc(r.group, r.object), end);
  }
  return moqctl_loc_min(mc_loc(r.group + moqcache_dead(r), 0), end);
}

static void mcs_item(
    const moqcache* c,
    u64             tag,
    moqctl_loc      cur,
    moqctl_loc      end,
    moqcache_item*  it) {
  usz off = mcs_scan(c, tag, cur);
  *it     = (moqcache_item){0};
  it->unknown =
      !(mcs_live_in(c, off, cur.group) &&
        moqcache_rec_at(c, off).object == cur.object);
  if (!it->unknown) {
    it->loc     = cur;
    it->next    = mcs_after(cur);
    it->payload = wired_span_of(
        c->arena + off + MOQCACHE_HDR, moqcache_rec_at(c, off).len);
    return;
  }
  it->next = mcs_stop(c, off, cur, end);
  it->gone = mcs_gone_at(c, tag, cur, &it->next);
  it->loc  = moqctl_loc_prev(it->next);
}

static int mcs_item_eq(const moqcache_item* a, const moqcache_item* b) {
  return a->unknown == b->unknown && a->gone == b->gone &&
         mc_loc_eq(a->loc, b->loc) && mc_loc_eq(a->next, b->next) &&
         a->payload.p == b->payload.p && a->payload.n == b->payload.n;
}

static moqctl_loc mcs_skip_to(
    const moqcache*      c,
    u64                  tag,
    moqctl_loc           cur,
    moqctl_loc           end,
    const moqcache_pick* k) {
  cur = mcs_skip(c, tag, cur, end);
  while (moqctl_loc_less(cur, end)) {
    moqcache_item it;
    mcs_item(c, tag, cur, end, &it);
    if (it.unknown || moqcache_picks(k, cur.object)) {
      break;
    }
    cur = mcs_skip(c, tag, it.next, end);
  }
  return cur;
}

/* low, or the first group from group's down that reads the same throughout
 * when what is known changes just before e. */
static u64 mcs_raise(u64 low, moqctl_loc e, u64 group) {
  u64 first = e.object ? e.group + 1 : e.group;
  if (e.group > group) {
    return low;
  }
  first = first > group ? group : first;
  return first > low ? first : low;
}

static u64 mcs_run_low(const moqcache* c, u64 tag, u64 group) {
  u64 low = 0;
  for (usz off = 0; off < c->used;
       off += moqcache_rec_size(moqcache_rec_at(c, off))) {
    moqcache_rec r = moqcache_rec_at(c, off);
    if (mcs_of(r, tag) && !moqcache_dead(r)) {
      low = mcs_raise(low, mc_loc(r.group, 1), group);
    }
  }
  for (usz i = 0; i < MOQCACHE_GONE_MAX; i++) {
    const mcs_gone* g = &g_mcs_gone[i];
    if (g->tag == tag && c->now < g->exp) {
      low = mcs_raise(low, g->lo, group);
      low = mcs_raise(low, mcs_after(g->last), group);
    }
  }
  return low;
}

/* A later group of tag is held. */
static int mcs_closed(const moqcache* c, u64 tag, u64 group) {
  int closed = 0;
  for (usz off = 0; off < c->used;
       off += moqcache_rec_size(moqcache_rec_at(c, off))) {
    moqcache_rec r = moqcache_rec_at(c, off);
    closed |= mcs_of(r, tag) && r.group > group;
  }
  return closed;
}

/* a comes before b, or was the first of two copies to arrive. */
static int mcs_in_order(const moqcache* c, u32 a, u32 b) {
  moqcache_rec x = moqcache_rec_at(c, a), y = moqcache_rec_at(c, b);
  if (x.tag != y.tag || x.group != y.group) {
    return x.tag != y.tag ? x.tag < y.tag : x.group < y.group;
  }
  return !moqcache_dead(x) && !moqcache_dead(y) &&
         (x.object != y.object ? x.object < y.object : a < b);
}

/* The entries name every held record once, in order, and the bytes no
 * record holds are the ones counted as waste. */
static int mcs_index_ok(const moqcache* c) {
  usz bytes = 0;
  for (usz i = 0; i < c->recs; i++) {
    moqcache_rec r = moqcache_rec_at(c, c->idx[i]);
    bytes += MOQCACHE_HDR + (moqcache_dead(r) ? 0 : r.len);
    if (r.at == MOQCACHE_CONDEMNED ||
        (i && !mcs_in_order(c, c->idx[i - 1], c->idx[i]))) {
      return 0;
    }
  }
  return c->recs == mc_count(c) && bytes + c->waste == c->used;
}

static u32 g_mcs_rng;

static u64 mcs_rand(u64 n) {
  g_mcs_rng = g_mcs_rng * 1664525u + 1013904223u;
  return (g_mcs_rng >> 12) % n;
}

/* Object IDs the random runs use start here or at 0. */
#define MCS_TOP (0x3FFFFFFFFFFFFFFFULL - 11)

/* One random lookup of each kind around Group top of tag, Objects from o. */
static int mcs_same(moqcache* c, u64 tag, u64 top, u64 o) {
  moqcache_item a, b;
  u64           g   = top > 14 ? top - 14 + mcs_rand(29) : mcs_rand(top + 3);
  moqctl_loc    cur = mc_loc(g, o + mcs_rand(12));
  u64           far = cur.object > o + 8; /* end stays past cur */
  moqctl_loc    end = mc_loc(g + far + mcs_rand(9), o + 9 + mcs_rand(3));
  moqcache_pick k   = {
      mcs_rand(3), {o + mcs_rand(9), o + 3}, {o + mcs_rand(9), o + 4}};
  int ok;
  moqcache_item_at(c, tag, cur, end, &a); /* expires first */
  mcs_item(c, tag, cur, end, &b);
  ok = mcs_item_eq(&a, &b);
  ok &= mc_loc_eq(moqcache_skip(c, tag, cur, end), mcs_skip(c, tag, cur, end));
  ok &= mc_loc_eq(
      moqcache_skip_to(c, tag, cur, end, &k),
      mcs_skip_to(c, tag, cur, end, &k));
  ok &= moqcache_run_low(c, tag, g) == mcs_run_low(c, tag, g);
  return ok & (moqcache_closed(c, tag, g) == mcs_closed(c, tag, g));
}

/* How a random run numbers a track's groups: ascending, descending, or
 * shuffled within 40 (so a group also comes back after others). */
enum { MCS_UP, MCS_DOWN, MCS_MIX, MCS_ORDERS };

static u64 mcs_next_group(int order, u64 g, u64 base) {
  u64 step = 1 + mcs_rand(5) / 3;
  if (order == MCS_MIX) {
    return base - mcs_rand(40);
  }
  return order == MCS_UP ? g + step : g - step;
}

/* One random run: three tracks, groups from base, Object IDs from top. */
typedef struct {
  moqcache* c;
  int       order;
  u64       base, top;
  u64       g[3], o[3];
  usz       pl;
} mcs_run;

/* One Object with a payload below pl bytes: gaps, copies, expiries (one in
 * 40 expired on arrival). */
static void mcs_append(mcs_run* m) {
  u64 t = mcs_rand(3);
  if (mcs_rand(4) == 0) {
    m->g[t] = mcs_next_group(m->order, m->g[t], m->base);
    m->o[t] = m->top + mcs_rand(3);
  }
  moqcache_append_exp(
      m->c, 20 + t, m->g[t], m->o[t],
      wired_span_of(mc_payload, mcs_rand(m->pl)),
      mcs_rand(9) ? ~(u64)0 : m->c->now + mcs_rand(300) / 4);
  m->o[t] += mcs_rand(12) ? 1 + mcs_rand(6) / 5 : 0;
  m->o[t] = moqctl_loc_min(mc_loc(0, m->o[t]), mc_loc(0, m->top + 11)).object;
}

/* Now and then a release, a dropped group, a late one's, a Gone range. */
static void mcs_disturb(mcs_run* m) {
  u64 t = mcs_rand(3), op = mcs_rand(200), tag = 20 + t;
  if (op == 0) {
    moqcache_release(m->c, tag);
  }
  if (op < 5) {
    moqcache_kill(m->c, tag, m->g[t]);
  }
  if (op > 194) {
    moqcache_kill(m->c, tag, m->g[t] - mcs_rand(9));
  }
  if (op == 5) {
    mcs_gone_put(
        m->c, (mcs_gone){
                  tag, m->c->now + 500, mc_loc(m->g[t], m->top + mcs_rand(9)),
                  mc_loc(m->g[t] + mcs_rand(3), m->top + 8 + 3 * mcs_rand(2))});
  }
}

/* steps rounds of up to burst Objects; after each, one lookup of each kind
 * and the index are what a scan of the arena finds. */
static void mcs_play(mcs_run* m, usz steps, usz burst) {
  int bad = 0;
  for (usz i = 0; i < steps; i++) {
    u64 t;
    for (usz n = mcs_rand(burst) + 1; n; n--) {
      mcs_append(m);
    }
    m->c->now++;
    mcs_disturb(m);
    t = mcs_rand(3);
    bad += !mcs_same(m->c, 20 + t, m->g[t], m->top) + !mcs_index_ok(m->c);
  }
  CHECK(bad == 0);
}

/* Every order of groups, IDs small and up to 2^62 - 1, in an arena that is
 * short of bytes (evicting most of the time) and in one that is short of
 * records only. */
static void test_moqcache_index_matches_scan(void) {
  static u8       arena[6000];
  static moqcache c;
  g_mcs_rng = 0x696478;
  for (int i = 0; i < 2 * MCS_ORDERS; i++) {
    u64     base = i < MCS_ORDERS ? 1ULL << 20 : 0x3FFFFFFFFFFFFFFFULL - 40000;
    u64     top  = i < MCS_ORDERS ? 0 : MCS_TOP;
    mcs_run m    = {&c, i % MCS_ORDERS, base, top, {base, base, base}, {0}, 90};
    m.o[0] = m.o[1] = m.o[2] = top;
    g_mcs_gone_n             = 0;
    bytes_memset(g_mcs_gone, 0, sizeof g_mcs_gone);
    moqcache_init(&c, arena, sizeof arena);
    mcs_play(&m, 15000, 1);
    bytes_memset(g_mcs_gone, 0, sizeof g_mcs_gone);
    g_mcs_gone_n = 0;
    moqcache_init(&c, mc_recs_arena, sizeof mc_recs_arena);
    m.pl = 1;
    for (usz n = 0; c.recs < MOQCACHE_MAX_RECS && n < 20000; n++) {
      moqcache_append(&c, 23, base + n, top, wired_span_of(mc_payload, 0));
    }
    CHECK(c.recs == MOQCACHE_MAX_RECS);
    mcs_play(&m, 150, 200);
  }
}

/* Objects of an older group are found where they belong, although they
 * arrived last. */
static void test_moqcache_index_older_group(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  mc_put(&c, MC_TAG, 5, 0, 1);
  mc_put(&c, MC_TAG, 3, 1, 1);
  mc_put(&c, MC_TAG, 3, 0, 1);
  CHECK(mc_has(&c, MC_TAG, 3, 0) && mc_has(&c, MC_TAG, 3, 1));
  CHECK(mc_loc_eq(
      moqcache_skip(&c, MC_TAG, mc_loc(3, 2), mc_loc(9, 0)), mc_loc(4, 0)));
  CHECK(moqcache_run_low(&c, MC_TAG, 4) == 4 && mcs_index_ok(&c));
}

/* draft-18 12.3: a group that expired is Unknown, as one never received
 * is: only the track's newest group, which may get more Objects, leaves a
 * tombstone. The records in between keep their place. */
static void test_moqcache_expiry_drops_closed_groups(void) {
  moqcache c;
  mc_init(&c, sizeof mc_arena);
  moqcache_append_exp(&c, MC_TAG, 1, 0, wired_span_of(mc_payload, 1), 10);
  moqcache_append_exp(&c, MC_TAG, 1, 1, wired_span_of(mc_payload, 1), 99);
  mc_put(&c, MC_TAG, 2, 0, 1);
  mc_put(&c, MC_TAG + 1, 1, 0, 1);
  moqcache_append_exp(&c, MC_TAG, 3, 0, wired_span_of(mc_payload, 1), 10);
  c.now = 10;
  CHECK(!mc_has(&c, MC_TAG, 1, 0) && !mc_has(&c, MC_TAG, 1, 1));
  CHECK(mc_has(&c, MC_TAG, 2, 0) && mc_has(&c, MC_TAG + 1, 1, 0));
  CHECK(c.recs == 3 && c.next_exp == ~(u64)0 && mcs_index_ok(&c));
  mc_put(&c, MC_TAG, 3, 1, 1);
  CHECK(!mc_has(&c, MC_TAG, 3, 1) && c.recs == 3);
  CHECK(moqcache_rec_at(&c, 0).group == 2);
}

void test_moqcache(void) {
  test_moqcache_index_matches_scan();
  test_moqcache_index_older_group();
  test_moqcache_expiry_drops_closed_groups();
  test_moqcache_max_recs_evicts_oldest();
  test_moqcache_max_recs_one_group();
  test_moqcache_max_recs_open_group();
  test_moqcache_run_low();
  test_moqcache_hole_is_one_item();
  test_moqcache_groups_stay_whole();
  test_moqcache_bytes_evict_in_batches();
  test_moqcache_evicts_last_group_whole();
  test_moqcache_burst_squeezes();
  test_moqcache_small_track_outlasts_video();
  test_moqcache_keeps_one_share();
  test_moqcache_keeps_a_quarter();
  test_moqcache_newest_groups_before_shares();
  test_moqcache_idle_open_groups_go();
  test_moqcache_refill_squeezes();
  test_moqcache_all_records_pinned();
  test_moqcache_kill_keeps_place();
  test_moqcache_expired_on_arrival();
  test_moqcache_gone_partial();
  test_moqcache_gone_whole_group();
  test_moqcache_gone_expires();
  test_moqcache_gone_full();
  test_moqcache_walk_resumes();
  test_moqcache_evict_drops_resume();
  test_moqcache_budget_evicts_only_when_needed();
  test_moqcache_evicts_oldest_group();
  test_moqcache_group_over_budget_dropped();
  test_moqcache_object_over_budget();
  test_moqcache_obj_max();
  test_moqcache_no_arena();
  test_moqcache_tags_share_arena();
  test_moqcache_items_cached();
  test_moqcache_items_evicted_prefix();
  test_moqcache_skip_nonexistent();
  test_moqcache_missing_group_unknown();
  test_moqcache_items_empty();
  test_moqcache_items_tombstone();
  test_moqcache_evicted_open_group_dead();
  test_moqcache_open_tombstone_kept();
}
