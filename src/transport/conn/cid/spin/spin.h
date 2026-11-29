#ifndef SPIN_SPIN_H
#define SPIN_SPIN_H

#include "common/platform/sys/syscall.h"

/* RFC 9000 17.3.1 / 17.4: the latency spin bit. On the highest-numbered
 * packet received, the client sets its outgoing spin to the inverse of the
 * received bit and the server sets it equal. The bit thus flips once per
 * round trip, letting on-path observers measure RTT. It is the third bit
 * (0x20) of a short header's first byte. */

#define SPIN_BIT 0x20

/* The spin bit value to send next, given our role (is_server) and the spin
 * bit observed on the peer's highest-numbered packet. Returns 0 or 1. */
int spin_outgoing(int is_server, int peer_spin);

/* Extract the spin bit (0/1) from a short-header first byte. */
int spin_get(u8 byte0);

/* Set or clear the spin bit in a short-header first byte. */
u8 spin_set(u8 byte0, int spin);

/* RFC 9000 17.4 / RFC 9312 3.8.2: an endpoint disables its participation in
 * the spin bit for a random selection of paths / connection IDs. RFC 9000's
 * MUST is at least 1 in 16; RFC 9312 asks every endpoint for at least 1 in 8,
 * so this draws 1 in 8. `rand_byte` is one uniformly random byte (e.g. from
 * rng_bytes); 1/8 of its values select disablement. */
int spin_disabled(u8 rand_byte);

/* RFC 9000 17.4: the random spin value sent while disabled, from bit 7 of
 * the same `rand_byte` -- a bit spin_disabled does not read. */
int spin_random(u8 rand_byte);

/* Like spin_outgoing, but when `disabled` (the spin_disabled draw) is set
 * it ignores `peer_spin` and sends `rnd` (the spin_random draw). */
int spin_outgoing_ex(int is_server, int peer_spin, int disabled, int rnd);

#endif
