#include "transport/conn/path/mpath/mpath.h"

#include "test.h"
#include "transport/conn/path/mpath/pnkey.h"

#define MPT_LAST (WIRED_PATH_SLOTS - 1)

/* RFC 10069 2.1: the usable IDs end at the smaller of both limits. */
static void test_mpath_init(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, 1);
  for (u32 i = 0; i < WIRED_PATH_SLOTS; i++) {
    CHECK(m.slot[i].id == i);
    CHECK(m.slot[i].st == (i ? MPATH_IDLE : MPATH_OPEN));
  }
  CHECK(m.local_max == MPT_LAST);
  CHECK(mpath_limit(&m) == (MPT_LAST ? 1 : 0));
  mpath_init(&m, WIRED_PATH_SLOTS, 0);
  CHECK(mpath_limit(&m) == 0);
  mpath_init(&m, WIRED_PATH_SLOTS, MPATH_ID_MAX);
  CHECK(mpath_limit(&m) == MPT_LAST);
}

/* An ID above our limit is told from one that was used and is finished. */
static void test_mpath_find(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, 9);
  CHECK(mpath_find(&m, 0) == 0);
  CHECK(mpath_find(&m, MPT_LAST) == MPT_LAST);
  CHECK(mpath_find(&m, WIRED_PATH_SLOTS) == MPATH_OVER);
  CHECK(mpath_find(&m, VARINT_MAX) == MPATH_OVER);
  mpath_retain(&m, MPT_LAST, 3, 4);
  CHECK(m.slot[MPT_LAST].free_at_ms == 7);
  CHECK(mpath_find(&m, MPT_LAST) == MPT_LAST);
  mpath_free(&m, MPT_LAST);
  CHECK(mpath_find(&m, MPT_LAST) == MPATH_GONE);
  CHECK(mpath_find(&m, WIRED_PATH_SLOTS) == MPATH_OVER);
  CHECK(mpath_raise(&m) == 1);
  CHECK(mpath_find(&m, WIRED_PATH_SLOTS) == MPT_LAST);
  CHECK(mpath_find(&m, MPT_LAST) == MPATH_GONE);
  CHECK(mpath_raise(&m) == 0);
}

/* RFC 10069 4.6: below initial_max_path_id or above 2^32-1 is invalid; a
 * value that does not raise the limit is ignored. */
static void test_mpath_peer_max(void) {
  mpath m;
  mpath_init(&m, 1, 2);
  CHECK(mpath_peer_max(&m, 1) == 0);
  CHECK(mpath_peer_max(&m, 2) == 1 && m.peer_max == 2);
  CHECK(mpath_peer_max(&m, 5) == 1 && m.peer_max == 5);
  CHECK(mpath_peer_max(&m, 4) == 1 && m.peer_max == 5);
  CHECK(mpath_peer_max(&m, MPATH_ID_MAX + 1) == 0 && m.peer_max == 5);
  CHECK(mpath_peer_max(&m, MPATH_ID_MAX) == 1 && m.peer_max == MPATH_ID_MAX);
}

/* RFC 10069 4.3: a status not newer than one already received is ignored;
 * the numbers are per path and shared by both frame types. */
static void test_mpath_status(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, 9);
  CHECK(mpath_peer_status(&m, 0, 0, 1) == 1 && m.slot[0].peer_backup == 1);
  CHECK(mpath_peer_status(&m, 0, 0, 0) == 0 && m.slot[0].peer_backup == 1);
  CHECK(mpath_peer_status(&m, 0, 7, 0) == 1 && m.slot[0].peer_backup == 0);
  CHECK(mpath_peer_status(&m, 0, 6, 1) == 0 && m.slot[0].peer_backup == 0);
  CHECK(mpath_peer_status(&m, 0, VARINT_MAX, 1) == 1);
  CHECK(mpath_peer_status(&m, 0, VARINT_MAX, 0) == 0);
#if WIRED_PATH_SLOTS > 1
  CHECK(m.slot[1].st == MPATH_IDLE);
  CHECK(mpath_peer_status(&m, 1, 3, 1) == 1 && m.slot[1].peer_backup == 1);
  CHECK(mpath_local_status(&m, 1, 1) == 0);
#endif
  CHECK(mpath_local_status(&m, 0, 1) == 0 && m.slot[0].local_backup == 1);
  CHECK(mpath_local_status(&m, 0, 0) == 1 && m.slot[0].local_backup == 0);
  CHECK(mpath_local_status(&m, 0, 1) == 2 && m.slot[0].local_backup == 1);
}

/* However fast paths come and go, no more than the table's are open or
 * retained, and every path ID is given out once. */
static void test_mpath_churn(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, MPATH_ID_MAX);
  for (int i = 0; i < 1000; i++) {
    int s                = i % WIRED_PATH_SLOTS;
    m.slot[s].st         = MPATH_OPEN;
    m.slot[s].abandon_rx = 1;
    mpath_peer_status(&m, s, 9, 1);
    mpath_retain(&m, s, (u64)i, 0);
    CHECK(
        mpath_count(&m, MPATH_OPEN) + mpath_count(&m, MPATH_RETAINED) <=
        WIRED_PATH_SLOTS);
    CHECK(mpath_raise(&m) == 0);
    mpath_free(&m, s);
    CHECK(mpath_raise(&m) == 1);
    CHECK(m.slot[s].id == (u32)(WIRED_PATH_SLOTS + i));
    CHECK(m.slot[s].st == MPATH_IDLE && m.slot[s].abandon_rx == 0);
    CHECK(m.slot[s].peer_backup == 0 && m.slot[s].peer_status_next == 0);
  }
  CHECK(m.local_max == WIRED_PATH_SLOTS - 1 + 1000);
}

/* RFC 10069 4.6: path IDs end at 2^32-1. */
static void test_mpath_last_id(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, MPATH_ID_MAX);
  m.local_max = MPATH_ID_MAX - 1;
  mpath_free(&m, 0);
  CHECK(mpath_raise(&m) == 1 && m.slot[0].id == MPATH_ID_MAX);
  CHECK(mpath_find(&m, MPATH_ID_MAX) == 0);
  mpath_free(&m, 0);
  CHECK(mpath_raise(&m) == 0 && m.slot[0].st == MPATH_FREE);
  CHECK(m.local_max == MPATH_ID_MAX);
  CHECK(mpath_find(&m, MPATH_ID_MAX) == MPATH_GONE);
  CHECK(mpath_find(&m, MPATH_ID_MAX + 1) == MPATH_OVER);
}

/* An option smaller than the table leaves the other slots without an ID. */
static void test_mpath_fewer_paths(void) {
#if WIRED_PATH_SLOTS > 2
  mpath m;
  mpath_init(&m, 2, 9);
  CHECK(mpath_count(&m, MPATH_FREE) == WIRED_PATH_SLOTS - 2);
  CHECK(mpath_raise(&m) == 0 && mpath_find(&m, 2) == MPATH_OVER);
  mpath_free(&m, 1);
  CHECK(mpath_raise(&m) == 1 && mpath_find(&m, 2) == 1);
  CHECK(mpath_count(&m, MPATH_FREE) == WIRED_PATH_SLOTS - 2);
#endif
}

/* RFC 10069 3.4: the time to keep a path runs from the client's PATH_ABANDON,
 * else from ours; a repeat does not prolong it. */
static void test_mpath_abandon(void) {
  mpath m;
  mpath_init(&m, WIRED_PATH_SLOTS, 9);
  mpath_retain(&m, 0, 100, 30);
  CHECK(m.slot[0].free_at_ms == 130 && !m.slot[0].abandon_rx);
  CHECK(mpath_peer_abandon(&m, 0, 110) == 0);
  CHECK(m.slot[0].free_at_ms == 140 && m.slot[0].abandon_rx);
  CHECK(mpath_peer_abandon(&m, 0, 120) == 0 && m.slot[0].free_at_ms == 140);
  CHECK(mpath_peer_abandon(&m, WIRED_PATH_SLOTS, 1) == MPATH_OVER);
  mpath_init(&m, WIRED_PATH_SLOTS, 9);
  CHECK(mpath_peer_abandon(&m, 0, 110) == 0 && m.slot[0].st == MPATH_OPEN);
  mpath_retain(&m, 0, 200, 30);
  CHECK(m.slot[0].abandon_rx && m.slot[0].free_at_ms == 230);
}

/* Slot 0's path goes unanswered and gets IDs of 8 bytes, all of b. */
static mpath_dead* mpath_test_bury(mpath* m, u8 b) {
  mpath_dead* d;
  mpath_retain(m, 0, 100, 30);
  d = mpath_bury(m, 0);
  if (d) {
    bytes_memset(d->cid, b, sizeof d->cid);
    d->cid_len[0] = d->cid_len[1] = 8;
    d->cid[1][0]                  = (u8)~b;
  }
  mpath_free(m, 0);
  CHECK(mpath_raise(m) == 1);
  return d;
}

static void test_mpath_dead(void) {
  mpath    m;
  const u8 a[8] = {1, 1, 1, 1, 1, 1, 1, 1}, b[8] = {0xfe, 1, 1, 1, 1, 1, 1, 1};
  const u8 z[8] = {0};
  mpath_init(&m, WIRED_PATH_SLOTS, 9);
  CHECK(!mpath_dead_has(&m, wired_span_of(z, 0)));
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    CHECK(mpath_dead_room(&m) && mpath_test_bury(&m, (u8)(i + 1)) != 0);
  }
  CHECK(!mpath_dead_room(&m) && mpath_test_bury(&m, 9) == 0);
  CHECK(mpath_dead_has(&m, wired_span_of(a, 8)));
  CHECK(mpath_dead_has(&m, wired_span_of(b, 8)));
  CHECK(!mpath_dead_has(&m, wired_span_of(a, 7)));
  CHECK(!mpath_dead_has(&m, wired_span_of(z, 8)) && !mpath_dead_timed(&m));
  CHECK(mpath_peer_abandon(&m, 0, 500) == MPATH_GONE && mpath_dead_timed(&m));
  CHECK(mpath_peer_abandon(&m, 0, 510) == MPATH_GONE);
  mpath_dead_expire(&m, 529);
  CHECK(mpath_dead_has(&m, wired_span_of(a, 8)) && !mpath_dead_room(&m));
  mpath_dead_expire(&m, 530);
  CHECK(!mpath_dead_has(&m, wired_span_of(a, 8)) && mpath_dead_room(&m));
  CHECK(!mpath_dead_timed(&m));
}

/* RFC 10069 2.4: a key holds a 62-bit packet number and a slot. */
static void test_pnkey(void) {
  u64 max = ((u64)1 << 62) - 1;
  CHECK(pnkey_of(0, 0) == 0 && pnkey_of(0, 7) == 7 && pnkey_of(0, max) == max);
  CHECK(pnkey_of(3, max) == PNKEY_LOST && PNKEY_LOST == ~(u64)0);
  for (int slot = 0; slot < 4; slot++) {
    u64 k = pnkey_of(slot, max - 1);
    CHECK(pnkey_slot(k) == slot && pnkey_pn(k) == max - 1);
    CHECK(pnkey_on(k, slot) && !pnkey_on(k, slot ^ 1));
    CHECK(pnkey_slot(pnkey_of(slot, 0)) == slot);
    CHECK(pnkey_pn(pnkey_of(slot, 0)) == 0);
  }
  CHECK(!pnkey_on(PNKEY_LOST, 3)); /* no packet, so on no slot */
}

void test_mpath(void) {
  test_pnkey();
  test_mpath_init();
  test_mpath_find();
  test_mpath_peer_max();
  test_mpath_status();
  test_mpath_churn();
  test_mpath_last_id();
  test_mpath_fewer_paths();
  test_mpath_abandon();
  test_mpath_dead();
}
