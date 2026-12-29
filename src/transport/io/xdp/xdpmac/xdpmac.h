#ifndef XDPMAC_XDPMAC_H
#define XDPMAC_XDPMAC_H

#include "common/platform/sys/syscall.h"
#include "common/profile/conntable_cap.h"
#include "common/profile/path_slots.h"

/* peer ip -> (peer mac, our ip) reflect cache for the AF_XDP TX path. The
 * server never initiates a flow, so every peer is learned from a received
 * frame first: its MAC, and the address it sent to (ours, the source of
 * every reply). A TX lookup miss means "drop and let QUIC retransmit". Keys
 * and our addresses are 16 bytes, IPv4 ones v4-mapped, as in sockaddr. */

enum {
  /** Client addresses when every connection has all its paths (RFC 10069), at
   * least 64. */
  XDPMAC_PEERS = WIRED_CONNTABLE_CAP * WIRED_PATH_SLOTS > 64
                     ? WIRED_CONNTABLE_CAP* WIRED_PATH_SLOTS
                     : 64,
  /** Number of cache slots. Half of them spare, a window rarely fills with
   * XDPMAC_PEERS peers: in about 1 of 72 tables with 4096 peers, 1 of 160 with
   * 2048. */
  XDPMAC_CAP = 2 * XDPMAC_PEERS,
  /** Slots a peer may be in: these, from the one its hash names. */
  XDPMAC_WINDOW = 32
};

/** Fixed-capacity cache. A search starts at a slot taken from a keyed hash of
 * the address and ends at the peer, at the first free slot (a slot never gets
 * free again, so the peer is not behind it), or at the end of the window. A new
 * peer that finds its window full takes one of the window's first eight slots,
 * in turn. A peer that lost its slot is back with its next packet. */
typedef struct {
  /** peer address key; valid if used */
  u8 ip[XDPMAC_CAP][16];
  /** our address the peer sent to */
  u8 our[XDPMAC_CAP][16];
  /** Ethernet MAC learned for ip */
  u8 mac[XDPMAC_CAP][6];
  /** 1 if the slot holds an entry */
  u8 used[XDPMAC_CAP];
  /** evictions so far: whose turn it is */
  u32 clock;
  /** the hash key */
  u64 key[2];
} xdpmac;

/** Empty the cache (all slots free, clock at 0) and set its hash key: 16
 * random bytes, copied. */
void xdpmac_init(xdpmac* c, const u8 key[16]);

/** Learn (or refresh) peer's MAC and our address. An existing entry for
 * peer is updated in place; otherwise a free slot of its window is taken, and
 * with none free another peer is evicted. */
void xdpmac_learn(
    xdpmac* c, const u8 peer[16], const u8 mac[6], const u8 our[16]);

/** Look up peer. On a hit copies its MAC into mac_out and our address into
 * our_out and returns 1; returns 0 on a miss (outputs untouched). */
int xdpmac_lookup(
    const xdpmac* c, const u8 peer[16], u8 mac_out[6], u8 our_out[16]);

#endif
