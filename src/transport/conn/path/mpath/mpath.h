#ifndef MPATH_MPATH_H
#define MPATH_MPATH_H

#include "common/platform/sys/syscall.h"
#include "common/profile/path_slots.h"

/** RFC 10069 3: which path IDs of a connection exist and what each is worth.
 * Every ID the server permits has a slot from the moment it is permitted;
 * the client is allowed a further ID only when a slot is freed for it. */

/** RFC 10069 4.6: the largest path ID. */
#define MPATH_ID_MAX 0xffffffffull
/** mpath_find: used and finished, the frame is ignored (RFC 10069 4). */
#define MPATH_GONE (-1)
/** mpath_find: above our limit, a PROTOCOL_VIOLATION (RFC 10069 4). */
#define MPATH_OVER (-2)

/** What a slot holds. */
enum {
  /** No path ID. */
  MPATH_FREE = 0,
  /** Permitted; no packet seen. */
  MPATH_IDLE,
  /** A packet arrived; the client's address is not validated. */
  MPATH_VALIDATING,
  /** Validated and usable. */
  MPATH_OPEN,
  /** Abandoned; remembered until free_at_ms. */
  MPATH_RETAINED
};

/** One path. */
typedef struct {
  /** Its path ID; without meaning while st is MPATH_FREE. */
  u32 id;
  /** MPATH_FREE to MPATH_RETAINED. */
  u8 st;
  /** 1 once our PATH_ABANDON was sent. */
  u8 abandon_tx;
  /** 1 once the client's PATH_ABANDON was received. */
  u8 abandon_rx;
  /** 1 while the client declares this path a backup. */
  u8 peer_backup;
  /** 1 while we declare it a backup. */
  u8 local_backup;
  /** Lowest path status sequence number still accepted. */
  u64 peer_status_next;
  /** Path status sequence number of the next frame we send. */
  u64 local_status_seq;
  /** When to free the slot; MPATH_RETAINED only. */
  u64 free_at_ms;
} mpath_slot;

/** The paths of one connection. */
typedef struct {
  /** Slots 0 to n-1 are in use. */
  mpath_slot slot[WIRED_PATH_SLOTS];
  /** The largest path ID we permit. */
  u64 local_max;
  /** The client's initial_max_path_id. */
  u64 peer_initial;
  /** The largest path ID the client permits. */
  u64 peer_max;
  /** How many slots may hold a path. */
  u8 n;
} mpath;

/* Path 0 open, 1 to max_paths-1 idle. max_paths is 1 to WIRED_PATH_SLOTS,
 * peer_initial at most MPATH_ID_MAX. */
void mpath_init(mpath* m, u32 max_paths, u64 peer_initial);

/* The slot of path_id, MPATH_GONE or MPATH_OVER. */
int mpath_find(const mpath* m, u64 path_id);

/* RFC 10069 2.1: the largest path ID either side may use. */
u64 mpath_limit(const mpath* m);

/* A MAX_PATH_ID frame with value v. 0 when v is invalid (RFC 10069 4.6:
 * PROTOCOL_VIOLATION), else 1. */
int mpath_peer_max(mpath* m, u64 v);

/* A PATH_STATUS_BACKUP (backup 1) or PATH_STATUS_AVAILABLE (0) frame. 1 when
 * applied, 0 when an equal or later one came before it (RFC 10069 4.3). */
int mpath_peer_status(mpath* m, int slot, u64 seq, int backup);

/* Declare the slot backup (1) or available (0); returns the sequence number
 * for the frame that says so. */
u64 mpath_local_status(mpath* m, int slot, int backup);

/* The path is abandoned: remember it until free_at_ms. */
void mpath_retain(mpath* m, int slot, u64 free_at_ms);

/* The path is finished: its ID is gone for good. */
void mpath_free(mpath* m, int slot);

/* Give one free slot the next path ID. 1 when local_max rose, 0 without a
 * free slot or when the IDs are used up. */
int mpath_raise(mpath* m);

/* How many slots are in state st. */
int mpath_count(const mpath* m, u8 st);

#endif
