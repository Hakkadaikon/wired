#ifndef COMMON_PROFILE_PATH_SLOTS_H
#define COMMON_PROFILE_PATH_SLOTS_H

#include "common/profile/moqt_room.h"

/** Paths one connection can hold at a time (RFC 10069), counting those
 * abandoned but still remembered. It sizes the per-path state of every
 * connection. */
#ifndef WIRED_PATH_SLOTS
#define WIRED_PATH_SLOTS 4
#endif
_Static_assert(
    WIRED_PATH_SLOTS >= 1 && WIRED_PATH_SLOTS <= 4,
    "a path slot is stored in two bits");

#endif
