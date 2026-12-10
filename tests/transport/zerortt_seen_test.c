#include "common/platform/clock/mono.h"
#include "common/platform/thread/thread.h"
#include "test.h"

/* RFC 9846 8.1 / RFC 9001 9.2: a server must reject 0-RTT for any ticket it
 * has already seen once -- this bounded, process-lifetime, single-process
 * tracker is the thing zerortt_replay_ok's ticket_first_use argument
 * comes from. */

static wired_span zerortt_seen_span(const u8* p, usz n) {
  return wired_span_of(p, n);
}

/* A ticket identity never seen before is a first use. */
static void test_seen_fresh_is_first_use(void) {
  zerortt_seen s;
  const u8     id[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  zerortt_seen_init(&s);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(id, sizeof id)) == 1);
}

/* The same identity presented a second time is a replay, not a first use. */
static void test_seen_replay_is_not_first_use(void) {
  zerortt_seen s;
  const u8     id[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  zerortt_seen_init(&s);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(id, sizeof id)) == 1);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(id, sizeof id)) == 0);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(id, sizeof id)) == 0);
}

/* Two distinct identities are each their own first use, independently. */
static void test_seen_distinct_identities_independent(void) {
  zerortt_seen s;
  const u8     a[4] = {0xaa, 0xaa, 0xaa, 0xaa};
  const u8     b[4] = {0xbb, 0xbb, 0xbb, 0xbb};
  zerortt_seen_init(&s);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(a, sizeof a)) == 1);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(b, sizeof b)) == 1);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(a, sizeof a)) == 0);
  CHECK(zerortt_seen_check(&s, zerortt_seen_span(b, sizeof b)) == 0);
}

/* RFC 9846 8.2 (8446-094 gap): a full ring never forgets an entry that can
 * still be replayed -- a new identity is refused (no 0-RTT) and the oldest
 * stays a replay; once the oldest is ZERORTT_SEEN_LIVE_SECS old it is
 * evicted to make room. */
static zerortt_seen g_zrs_full;
static u8           g_zrs_full_id[ZERORTT_SEEN_CAP + 1][4];

/* Fill g_zrs_full at time 100 with entries live for life seconds. */
static zerortt_seen* zrs_fill(u64 life) {
  zerortt_seen_init(&g_zrs_full);
  for (usz i = 0; i < ZERORTT_SEEN_CAP + 1; i++) {
    g_zrs_full_id[i][0] = (u8)i;
    g_zrs_full_id[i][1] = (u8)(i >> 8);
    g_zrs_full_id[i][2] = 0xEE;
    g_zrs_full_id[i][3] = 0xEE;
  }
  for (usz i = 0; i < ZERORTT_SEEN_CAP; i++) {
    wired_span id = zerortt_seen_span(g_zrs_full_id[i], 4);
    CHECK(zerortt_seen_check_live(&g_zrs_full, id, 100, life) == 1);
  }
  return &g_zrs_full;
}

static void test_seen_full_refuses_until_expired(void) {
  zerortt_seen* s    = zrs_fill(ZERORTT_SEEN_LIVE_SECS);
  u64           live = 100 + ZERORTT_SEEN_LIVE_SECS;
  wired_span    nw   = zerortt_seen_span(g_zrs_full_id[ZERORTT_SEEN_CAP], 4);
  CHECK(zerortt_seen_check_at(s, nw, live - 1) == 0);
  CHECK(
      zerortt_seen_check_at(
          s, zerortt_seen_span(g_zrs_full_id[0], 4), live - 1) == 0);
  CHECK(zerortt_seen_check_at(s, nw, live) == 1);
}

/* RFC 9000 8.1.4 (NEW_TOKEN record): entries live as long as the caller's
 * token lifetime, far past ZERORTT_SEEN_LIVE_SECS; a ring full of live
 * entries refuses a new token until the oldest has expired. */
static void test_seen_full_refuses_long_life(void) {
  u64           life = 1000;
  zerortt_seen* s    = zrs_fill(life);
  wired_span    nw   = zerortt_seen_span(g_zrs_full_id[ZERORTT_SEEN_CAP], 4);
  CHECK(
      zerortt_seen_check_live(s, nw, 100 + ZERORTT_SEEN_LIVE_SECS, life) == 0);
  CHECK(zerortt_seen_check_live(s, nw, 100 + life - 1, life) == 0);
  CHECK(zerortt_seen_check_live(s, nw, 100 + life, life) == 1);
}

/* A lock left held (a worker killed inside the critical section) refuses
 * after a bounded wait instead of wedging every worker. That timeout marks
 * the tracker stuck: later checks refuse at once without taking the lock
 * (even once it reads free), so repeated Initials do not each wait
 * ZERORTT_SEEN_WAIT_MS. */
static void test_seen_stuck_lock_refuses(void) {
  zerortt_seen s;
  const u8     id[4] = {8, 8, 8, 8};
  zerortt_seen_init(&s);
  CHECK(s.stuck == 0);
  s.lock = 1;
  CHECK(zerortt_seen_check_at(&s, zerortt_seen_span(id, 4), 100) == 0);
  CHECK(s.stuck == 1);
  s.lock = 0;
  CHECK(zerortt_seen_check_at(&s, zerortt_seen_span(id, 4), 100) == 0);
  CHECK(s.lock == 0); /* never acquired */
  CHECK(s.count == 0);
}

/* RFC 9846 8.1 across threads: srvthreads workers share one tracker, so two
 * workers presented the same ticket at the same moment must still accept it
 * exactly once -- the look-up and the record are one atomic step. Two
 * threads race over the same ZRS_RACE_N identities; every identity counts
 * one first use in total, never two. */
#define ZRS_RACE_N 1500
static zerortt_seen g_zrs_race;
static int          g_zrs_go;

typedef struct {
  u8  salt;
  usz firsts;
} zrs_race_arg;

static void zrs_race_fn(void* p) {
  zrs_race_arg* a = p;
  u8            id[4];
  while (!__atomic_load_n(&g_zrs_go, __ATOMIC_ACQUIRE)) {
  }
  for (usz i = 0; i < ZRS_RACE_N; i++) {
    id[0] = (u8)i;
    id[1] = (u8)(i >> 8);
    id[2] = a->salt;
    id[3] = 0x7e;
    a->firsts += (usz)zerortt_seen_check(&g_zrs_race, zerortt_seen_span(id, 4));
  }
}

static void test_seen_two_threads_accept_once(void) {
  for (u8 round = 0; round < 4; round++) {
    wired_thread t[2];
    zrs_race_arg a[2] = {{round, 0}, {round, 0}};
    zerortt_seen_init(&g_zrs_race);
    __atomic_store_n(&g_zrs_go, 0, __ATOMIC_RELEASE);
    CHECK(wired_thread_start(&t[0], zrs_race_fn, &a[0]) == 0);
    CHECK(wired_thread_start(&t[1], zrs_race_fn, &a[1]) == 0);
    __atomic_store_n(&g_zrs_go, 1, __ATOMIC_RELEASE);
    wired_thread_join(&t[0]);
    wired_thread_join(&t[1]);
    CHECK(a[0].firsts + a[1].firsts == ZRS_RACE_N);
    CHECK(g_zrs_race.count <= ZERORTT_SEEN_CAP);
  }
}

/* Issue #342: a holder descheduled for a while (here: 200 ms) only delays
 * a waiter; the waiter still gets the lock once it is released, and the
 * tracker is not latched stuck. */
static zerortt_seen g_zrs_slow;
static int          g_zrs_slow_first;

static void zrs_slow_fn(void* p) {
  const u8 id[4] = {9, 9, 9, 9};
  (void)p;
  g_zrs_slow_first =
      zerortt_seen_check_at(&g_zrs_slow, zerortt_seen_span(id, 4), 100);
}

static void test_seen_slow_holder_waits(void) {
  wired_thread t;
  u64          end = clock_mono_ms() + 200;
  zerortt_seen_init(&g_zrs_slow);
  g_zrs_slow.lock = 1;
  CHECK(wired_thread_start(&t, zrs_slow_fn, 0) == 0);
  while (clock_mono_ms() < end) {
  }
  CHECK(g_zrs_slow.count == 0); /* the waiter has not got in yet */
  zerortt_seen_unlock(&g_zrs_slow);
  wired_thread_join(&t);
  CHECK(g_zrs_slow_first == 1);
  CHECK(g_zrs_slow.stuck == 0);
}

/* RFC 9846 8.2: the recording window opens once (the first open/query
 * wins); within ZERORTT_SEEN_LIVE_SECS of it only a ticket issued before it
 * is pre-start, and an explicit start time moves it. */
static void test_seen_pre_start_window(void) {
  zerortt_seen s;
  u64          live = ZERORTT_SEEN_LIVE_SECS;
  zerortt_seen_init(&s);
  zerortt_seen_open(&s, 500);
  zerortt_seen_open(&s, 900);                       /* already open */
  CHECK(zerortt_seen_pre_start(&s, 499, 500) == 1); /* older ticket */
  CHECK(zerortt_seen_pre_start(&s, 499, 500 + live - 1) == 1);
  CHECK(zerortt_seen_pre_start(&s, 499, 500 + live) == 0); /* window over */
  CHECK(zerortt_seen_pre_start(&s, 500, 500) == 0);        /* own ticket */
  zerortt_seen_set_started(&s, 1000);
  CHECK(zerortt_seen_pre_start(&s, 999, 1000) == 1);
  zerortt_seen_init(&s);
  CHECK(zerortt_seen_pre_start(&s, 99, 100) == 1); /* query opens it */
}

void test_zerortt_seen(void) {
  test_seen_pre_start_window();
  test_seen_two_threads_accept_once();
  test_seen_slow_holder_waits();
  test_seen_fresh_is_first_use();
  test_seen_replay_is_not_first_use();
  test_seen_distinct_identities_independent();
  test_seen_full_refuses_until_expired();
  test_seen_full_refuses_long_life();
  test_seen_stuck_lock_refuses();
}
