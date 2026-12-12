#ifndef RNG_RNG_H
#define RNG_RNG_H

#include "common/platform/sys/syscall.h"

/* CSPRNG via the Linux getrandom syscall. No libc. */

/* Fill buf with len cryptographically secure random bytes.
   Returns 1 when all len bytes are filled, 0 on error. */
int rng_bytes(u8* buf, usz len);

/* Test-only: the next n rng_bytes calls succeed, every later one fails
 * until reset with -1 (the default). Stands in for a getrandom(2) failure;
 * reset after the owning test. */
void rng_test_fail_after(int n);

#endif
