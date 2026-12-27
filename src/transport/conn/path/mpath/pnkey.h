#ifndef MPATH_PNKEY_H
#define MPATH_PNKEY_H

#include "common/platform/sys/syscall.h"
#include "common/profile/path_slots.h"

/** @file
 * RFC 10069 2.4: every path has its own packet numbers, so whatever
 * remembers a sent packet stores a key: the packet number (62 bits, RFC 9000
 * 12.3) with the path slot in the two bits above. On slot 0 the key is the
 * number itself. Two keys may be compared for order only inside one slot. */

_Static_assert(WIRED_PATH_SLOTS <= 4, "a packet key has two bits for the slot");

/** Lowest bit of the slot in a key. */
#define PNKEY_SHIFT 62

/** The key of a packet that is lost and no longer known by number. It is no
 * real packet's: numbers end below 2^62-1 (PN_LIMIT). It belongs to no slot,
 * although pnkey_slot reads 3 in it. */
#define PNKEY_LOST (~(u64)0)

/** @return the key of packet number pn on slot. */
static inline u64 pnkey_of(int slot, u64 pn) {
  return pn | (u64)slot << PNKEY_SHIFT;
}

/** @return the slot of a key other than PNKEY_LOST. */
static inline int pnkey_slot(u64 key) { return (int)(key >> PNKEY_SHIFT); }

/** @return the packet number of a key. */
static inline u64 pnkey_pn(u64 key) {
  return key & (((u64)1 << PNKEY_SHIFT) - 1);
}

/** @return 1 if key is a real packet's and that packet is on slot. */
static inline int pnkey_on(u64 key, int slot) {
  return key != PNKEY_LOST && pnkey_slot(key) == slot;
}

#endif
