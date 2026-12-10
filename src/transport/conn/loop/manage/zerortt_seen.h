#ifndef MANAGE_ZERORTT_SEEN_H
#define MANAGE_ZERORTT_SEEN_H

#include "common/bytes/span/span.h"

/* RFC 9846 8.1 / RFC 9001 9.2: a server MUST NOT accept 0-RTT for a ticket it
 * has already accepted 0-RTT for once -- single-use enforcement. This is a
 * bounded, process-lifetime tracker of ticket identities, shared by every
 * thread of the process (srvthreads workers) under one futex lock
 * (the sealed pre_shared_key identity bytes, which are unique per issuance
 * since ticket_seal draws a fresh random nonce every call); it feeds
 * zerortt_replay_ok's ticket_first_use argument (zerortt_policy.h).
 * A fixed-size ring: when it is full, the oldest entry is evicted only once
 * it can no longer be replayed (ZERORTT_SEEN_LIVE_SECS after it was
 * recorded); until then a new identity is refused (RFC 9846 8.2: a server
 * that cannot record a ClientHello must not accept its 0-RTT). */

#define ZERORTT_SEEN_CAP 4096

/* RFC 9846 8.2 / 8.3: how long after recording an entry a replay of it can
 * still pass the ticket-age freshness check -- the claimed-vs-measured
 * skew may sit anywhere in [-W, +W] (W = TICKET_FRESHNESS_WINDOW_SECS, 10)
 * when first accepted, so a replay fails it at most 2W later; +1 rounds the
 * one-second clock up. */
#define ZERORTT_SEEN_LIVE_SECS 21

/* Milliseconds a check sleeps on a held lock before it gives up and
 * refuses: orders of magnitude above one critical section (a 4096-entry
 * scan) plus a scheduler delay on a loaded box. Meant for a lock left held
 * by a killed worker; a live holder stopped that long, or a waiter losing
 * the lock to others that long under sustained contention, reaches it too
 * (it refuses, never accepts twice). */
#define ZERORTT_SEEN_WAIT_MS 1000

/** Fixed-capacity ring of seen 0-RTT ticket identity digests, for
 * single-use enforcement (RFC 9846 8.1 / RFC 9001 9.2). */
typedef struct {
  /** SHA-256 of each seen identity */
  u8 digest[ZERORTT_SEEN_CAP][32];
  /** ring write cursor */
  usz next;
  /** epoch secs each digest was recorded */
  u64 at[ZERORTT_SEEN_CAP];
  /** entries filled so far (<= CAP) */
  usz count;
  /** 0 free, 1 held (zerortt_seen_check's find+record), 2 held with
   * futex waiters */
  int lock;
  /** 1 once a check timed out on lock: every later check refuses without
   * waiting (the lock is presumed held by a dead worker for good) */
  int stuck;
  /** epoch secs the recording window opened (0 = not yet): see
   * zerortt_seen_pre_start */
  u64 started;
} zerortt_seen;

/* Reset s to empty. */
void zerortt_seen_init(zerortt_seen* s);

/* Check whether identity has been presented to s before; records it either
 * way, as one atomic step against every other thread calling this on s (so
 * a ticket raced on two threads is still a first use only once). Returns 1
 * on first use (identity was not already recorded), 0 on a replay (already
 * recorded). */
int zerortt_seen_check(zerortt_seen* s, wired_span identity);
/* zerortt_seen_check at now_secs (epoch seconds) instead of the clock; a
 * full ring whose oldest entry is still live refuses (returns 0). */
int zerortt_seen_check_at(zerortt_seen* s, wired_span identity, u64 now_secs);
/* zerortt_seen_check_at with entries live for life_secs instead of
 * ZERORTT_SEEN_LIVE_SECS: a full ring evicts its oldest only once that
 * entry is life_secs old (the NEW_TOKEN record passes the token lifetime).
 * Also 0 when the lock stays held past ZERORTT_SEEN_WAIT_MS (a worker
 * died holding it): refusing is the safe side. */
int zerortt_seen_check_live(
    zerortt_seen* s, wired_span identity, u64 now_secs, u64 life_secs);

/* RFC 9846 8.2: open s's recording window at now_secs unless it is
 * already open. The server opens it before it issues any ticket (sdrv_init),
 * so every ticket this instance issued has issued_at >= the window start. */
void zerortt_seen_open(zerortt_seen* s, u64 now_secs);
/* RFC 9846 8.2: 1 when a ticket issued at issued_at predates s's window
 * (opening it now if needed) while now_secs is still within
 * ZERORTT_SEEN_LIVE_SECS of the window start -- an earlier server instance
 * may have accepted 0-RTT for a ClientHello on that ticket that is in no
 * record here, and its replay can still pass freshness. A ticket this
 * instance issued cannot carry such a ClientHello.
 * shortcut: second granularity, so a ticket issued by an earlier instance
 * in the very second this one opened its window is not caught; carry
 * milliseconds in the ticket if restarts that fast matter. */
int zerortt_seen_pre_start(zerortt_seen* s, u64 issued_at, u64 now_secs);
/* Open s's recording window at secs, replacing any earlier start (e.g. a
 * server that knows its own start time). */
void zerortt_seen_set_started(zerortt_seen* s, u64 secs);

/* Across fork(2) (srvworkers): move the tracker *tab points at -- still
 * the process-local `local` -- into an anonymous shared mapping and point
 * *tab there, so the parent and every child keep one record. A second call
 * is a no-op. Returns 1 once shared, 0 if the mapping failed (*tab then
 * stays local). Call before forking. */
int zerortt_seen_share(zerortt_seen** tab, const zerortt_seen* local);

#endif
