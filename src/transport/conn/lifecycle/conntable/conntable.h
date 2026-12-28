#ifndef CONN_CONNTABLE_H
#define CONN_CONNTABLE_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "common/profile/path_slots.h"
#include "transport/packet/header/packet/header.h"

/** @file
 * RFC 9000 5.1/5.2: route an inbound datagram's Destination Connection ID to
 * one of a fixed number of live connection slots, so a single UDP socket can
 * serve several clients at once. A slot holds only a CID and a liveness flag;
 * the caller's own per-connection state (e.g. wired_srvloop + wired_server)
 * lives in a parallel array indexed the same way.
 * conntable_find is an open-addressing hash over every CID a slot owns; the
 * buckets are spread across the slots themselves (CONNTABLE_HB each), so the
 * (t, cap) API needs no separate index array. The hash is keyed per table
 * (conntable_seed). Worst case, if every CID shares a probe chain: a lookup
 * walks <= CONNTABLE_IDS * cap buckets and a rebuild is O(cap^2).
 * shortcut: insert and replacing a CID rebuild the index (O(cap), per
 * connection event, not per packet), so there are no tombstones; switch to
 * in-place delete if connection churn shows up in a profile. */

#ifndef WIRED_CONNTABLE_CAP
/** Connections a server holds at a time. */
#define WIRED_CONNTABLE_CAP 64
#endif
/* hix stores a slot index + 1 in a u16. */
_Static_assert(WIRED_CONNTABLE_CAP < 65535, "conntable hix is u16");

/** CIDs per slot: the DCID of the client's first Initial and two issued ones
 * for each path (RFC 10069 3.2). */
#define CONNTABLE_IDS (1 + 2 * WIRED_PATH_SLOTS)
/** Hash buckets per slot: the load stays <= 3/4, so a probe always reaches an
 * empty bucket. */
#define CONNTABLE_HB ((4 * CONNTABLE_IDS + 2) / 3)

/** One connection slot and its share of the CID index. */
typedef struct {
  /** The CIDs routing to this slot (RFC 9000 5.1 allows several per
   * connection). [0] is the Destination CID of the client's first Initial,
   * kept so that a retransmitted Initial still routes here instead of
   * spawning a duplicate connection (RFC 9000 7.2/17.2.2). After it come the
   * two IDs this server issued for each path; the peer may switch between
   * those of a path at ANY moment (RFC 9000 5.1.1: quic-go does so right
   * after the handshake flight), so an ID must route from the moment it is
   * advertised. */
  u8 cid[CONNTABLE_IDS][WIRED_MAX_CID_LEN];
  /** Their lengths, 0 = none. */
  u8  cid_len[CONNTABLE_IDS];
  int live; /**< 1 if this slot holds a connection, 0 if free */
  /** This slot's share of the table-wide CID hash index: bucket b lives at
   * t[b / CONNTABLE_HB].hix[b % CONNTABLE_HB] and holds a slot index + 1,
   * 0 when empty (so a zeroed table is a valid empty index). */
  u16 hix[CONNTABLE_HB];
  /** The index's hash key; only t[0]'s is used (see conntable_seed). */
  u32 hseed;
} conntable;

/** Where a datagram goes. */
typedef struct {
  /** The connection's slot, -1 when no CID matches. */
  int slot;
  /** The slot of the path the CID was issued for. */
  u8 path;
} conntable_hit;

/** Mark every slot free and reset the hash seed to 0 (deterministic). */
void conntable_init(conntable* t, usz cap);

/** Key the CID index with seed (a server draws it from the CSPRNG once, so a
 * client cannot pick Initial DCIDs that collide) and rebuild it. */
void conntable_seed(conntable* t, usz cap, u32 seed);

/** Find the live slot with a CID that exactly matches dcid. */
conntable_hit conntable_find(
    const conntable* t, usz cap, const u8* dcid, u8 dcid_len);

/** Claim the first free slot for a new connection whose first Initial had
 * the Destination CID cid.
 * @return the claimed slot index, or -1 if the table is full or
 *   cid_len exceeds WIRED_MAX_CID_LEN. */
int conntable_insert(conntable* t, usz cap, const u8* cid, u8 cid_len);

/** Free the slot at index i so it can be reused. Out-of-range i is a no-op. */
void conntable_remove(conntable* t, usz cap, int i);

/** Make cid the which-th (0 or 1) CID issued for path, one of slot i's path
 * slots, in place of the one there, which no longer routes (RFC 9000 5.1.2:
 * the peer retired it). Only replacing one costs a rebuild of the index.
 * @return 1 on success, 0 if slot i is not live or cid_len exceeds
 *   WIRED_MAX_CID_LEN (nothing is changed). */
int conntable_set_path_cid(
    conntable* t, usz cap, int i, int path, int which, wired_span cid);

/** conntable_set_path_cid for several in a row: the rebuild is left to the
 * caller (conntable_reindex), and until then a replaced CID's successor does
 * not route.
 * @return 0 as above, 1 when done, 2 when the index has to be rebuilt. */
int conntable_put_path_cid(
    conntable* t, usz cap, int i, int path, int which, wired_span cid);

/** Rebuild the CID hash index from every live slot's CIDs. */
void conntable_reindex(conntable* t, usz cap);

#endif
