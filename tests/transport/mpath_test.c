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
  mpath_retain(&m, MPT_LAST, 7);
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
    mpath_retain(&m, s, (u64)i);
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
}
