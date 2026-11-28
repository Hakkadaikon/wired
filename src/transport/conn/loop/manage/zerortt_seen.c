#include "transport/conn/loop/manage/zerortt_seen.h"

#include "common/arch/arch.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/platform/clock/clock.h"
#include "common/platform/clock/mono.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* mmap(2) flags for a region fork(2) children keep sharing with the parent
 * (Linux <sys/mman.h>). */
#define ZERORTT_SEEN_PROT_RW 0x3
#define ZERORTT_SEEN_MAP_SHARED_ANON 0x21

/* A waiter's futex timeout: how often it re-checks its deadline. */
#define ZERORTT_SEEN_NAP_MS 10

void zerortt_seen_init(zerortt_seen* s) {
  s->next    = 0;
  s->count   = 0;
  s->lock    = 0;
  s->stuck   = 0;
  s->started = 0;
}

/* The index of an existing entry matching digest, or -1. */
static int zerortt_seen_find(const zerortt_seen* s, const u8 digest[32]) {
  for (usz i = 0; i < s->count; i++) {
    if (ct_diff32(s->digest[i], digest) == 0) {
      return (int)i;
    }
  }
  return -1;
}

/* Append digest at the ring's write cursor, growing count until CAP, then
 * wrapping and overwriting the oldest entry. */
static void zerortt_seen_record(zerortt_seen* s, const u8 digest[32], u64 now) {
  usz i;
  for (i = 0; i < 32; i++) {
    s->digest[s->next][i] = digest[i];
  }
  s->at[s->next] = now;
  s->next        = (s->next + 1) % ZERORTT_SEEN_CAP;
  if (s->count < ZERORTT_SEEN_CAP) {
    s->count++;
  }
}

/* Take the lock marking it contended (2), so its unlock wakes waiters. */
static int zerortt_seen_grab(zerortt_seen* s) {
  return __atomic_exchange_n(&s->lock, 2, __ATOMIC_ACQUIRE) == 0;
}

/* Stop waiting: the deadline passed, or another waiter already latched s
 * stuck. */
static int zerortt_seen_give_up(const zerortt_seen* s, u64 end) {
  return __atomic_load_n(&s->stuck, __ATOMIC_ACQUIRE) || clock_mono_ms() >= end;
}

/* Sleep on the futex (non-private: the lock is shared across fork) until
 * the lock is free, re-checking every ZERORTT_SEEN_NAP_MS; 0 once
 * ZERORTT_SEEN_WAIT_MS pass without it. shortcut: clock_mono_ms() reads 0
 * on a clock_gettime failure, which would leave the wait unbounded;
 * CLOCK_MONOTONIC does not fail on Linux, bound by a nap count if it does. */
static int zerortt_seen_wait(zerortt_seen* s) {
  timespec ts  = {0, (i64)ZERORTT_SEEN_NAP_MS * 1000000};
  u64      end = clock_mono_ms() + ZERORTT_SEEN_WAIT_MS;
  while (!zerortt_seen_grab(s)) {
    if (zerortt_seen_give_up(s, end)) {
      return 0;
    }
    wired_arch_futex(&s->lock, WIRED_ARCH_FUTEX_WAIT, 2, &ts, 0, 0);
  }
  return 1;
}

/* The uncontended fast path (0 -> 1, no syscall), else wait. */
static int zerortt_seen_acquire(zerortt_seen* s) {
  int free = 0;
  return __atomic_compare_exchange_n(
             &s->lock, &free, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED) ||
         zerortt_seen_wait(s);
}

/* One lock over the whole table (a 0-RTT attempt is rare and the critical
 * section is one bounded scan): 0 free, 1 held, 2 held with waiters. A
 * timeout marks s stuck for good, so a client resending Initials does not
 * stall the worker ZERORTT_SEEN_WAIT_MS per check. shortcut: a live holder
 * stopped (SIGSTOP) past ZERORTT_SEEN_WAIT_MS, or a waiter that keeps
 * losing the lock to others under sustained contention for that long, also
 * latches s until restart -- safe (it refuses, never accepts twice) but it
 * disables 0-RTT; check the owner's liveness instead if that ever shows. */
static int zerortt_seen_lock(zerortt_seen* s) {
  if (__atomic_load_n(&s->stuck, __ATOMIC_ACQUIRE)) {
    return 0;
  }
  if (zerortt_seen_acquire(s)) {
    return 1;
  }
  __atomic_store_n(&s->stuck, 1, __ATOMIC_RELEASE);
  return 0;
}

static void zerortt_seen_unlock(zerortt_seen* s) {
  if (__atomic_exchange_n(&s->lock, 0, __ATOMIC_RELEASE) == 2) {
    wired_arch_futex(&s->lock, WIRED_ARCH_FUTEX_WAKE, 1, 0, 0, 0);
  }
}

/* The ring is full and its oldest entry (next to be overwritten) could
 * still be replayed (recorded less than life seconds ago) -- evicting it
 * would let that replay through. */
static int zerortt_seen_full_live(const zerortt_seen* s, u64 now, u64 life) {
  return s->count == ZERORTT_SEEN_CAP && now < s->at[s->next] + life;
}

/* Find, and record on a miss. 1 on first use; 0 on a replay or when there
 * is no room to record (RFC 8446 8.2: refuse rather than forget). Caller
 * holds s->lock. */
static int zerortt_seen_find_or_record(
    zerortt_seen* s, const u8 digest[32], u64 now, u64 life) {
  if (zerortt_seen_find(s, digest) >= 0) {
    return 0;
  }
  if (zerortt_seen_full_live(s, now, life)) {
    return 0;
  }
  zerortt_seen_record(s, digest, now);
  return 1;
}

int zerortt_seen_check(zerortt_seen* s, wired_span identity) {
  return zerortt_seen_check_at(s, identity, wired_clock_epoch_secs());
}

int zerortt_seen_check_at(zerortt_seen* s, wired_span identity, u64 now_secs) {
  return zerortt_seen_check_live(s, identity, now_secs, ZERORTT_SEEN_LIVE_SECS);
}

int zerortt_seen_check_live(
    zerortt_seen* s, wired_span identity, u64 now_secs, u64 life_secs) {
  u8  digest[32];
  int first;
  wired_sha256(identity.p, identity.n, digest);
  if (!zerortt_seen_lock(s)) {
    return 0;
  }
  first = zerortt_seen_find_or_record(s, digest, now_secs, life_secs);
  zerortt_seen_unlock(s);
  return first;
}

void zerortt_seen_open(zerortt_seen* s, u64 now_secs) {
  u64 unset = 0;
  __atomic_compare_exchange_n(
      &s->started, &unset, now_secs, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

int zerortt_seen_pre_start(zerortt_seen* s, u64 issued_at, u64 now_secs) {
  u64 started;
  zerortt_seen_open(s, now_secs);
  started = __atomic_load_n(&s->started, __ATOMIC_ACQUIRE);
  return issued_at < started && now_secs < started + ZERORTT_SEEN_LIVE_SECS;
}

void zerortt_seen_set_started(zerortt_seen* s, u64 secs) {
  __atomic_store_n(&s->started, secs, __ATOMIC_RELEASE);
}

int zerortt_seen_share(zerortt_seen** tab, const zerortt_seen* local) {
  i64 p;
  if (*tab != local) {
    return 1;
  }
  p = wired_arch_mmap(
      0, sizeof(zerortt_seen), ZERORTT_SEEN_PROT_RW,
      ZERORTT_SEEN_MAP_SHARED_ANON, -1, 0);
  if (p < 0) {
    return 0;
  }
  bytes_memcpy((void*)p, local, sizeof(zerortt_seen));
  *tab = (zerortt_seen*)p;
  return 1;
}
