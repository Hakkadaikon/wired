#include "transport/io/xdp/xdpmac/xdpmac.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* Where the search for peer starts. Addresses made to share a slot cost a
 * search through all of them, as many different ones do. */
static u32 xdpmac_home(const u8 peer[16]) {
  u64 h = be_get_be64(peer) ^ be_get_be64(peer + 8);
  return (u32)((h * 0x9e3779b97f4a7c15ull) >> 32) % XDPMAC_CAP;
}

/* The search for peer ends at slot i: its entry, or a free one. */
static int xdpmac_stop(const xdpmac* c, u32 i, const u8 peer[16]) {
  return !c->used[i] ||
         wired_span_eq(wired_span_of(c->ip[i], 16), wired_span_of(peer, 16));
}

/* The slot a new peer takes when none is free: one of the eight behind its
 * start, in turn, so that it is found at once from then on. */
static u32 xdpmac_victim(xdpmac* c, const u8 peer[16]) {
  return (xdpmac_home(peer) + c->clock++ % 8) % XDPMAC_CAP;
}

/* Index of the entry for peer or of the free slot it would take, or -1. */
static i32 xdpmac_find(const xdpmac* c, const u8 peer[16]) {
  u32 i = xdpmac_home(peer);
  for (u32 n = 0; n < XDPMAC_CAP; n++) {
    if (xdpmac_stop(c, i, peer)) {
      return (i32)i;
    }
    i = (i + 1) % XDPMAC_CAP;
  }
  return -1;
}

void xdpmac_init(xdpmac* c) { bytes_memset(c, 0, sizeof *c); }

void xdpmac_learn(
    xdpmac* c, const u8 peer[16], const u8 mac[6], const u8 our[16]) {
  i32 i    = xdpmac_find(c, peer);
  u32 slot = i >= 0 ? (u32)i : xdpmac_victim(c, peer);
  bytes_memcpy(c->ip[slot], peer, 16);
  bytes_memcpy(c->our[slot], our, 16);
  bytes_memcpy(c->mac[slot], mac, 6);
  c->used[slot] = 1;
}

int xdpmac_lookup(
    const xdpmac* c, const u8 peer[16], u8 mac_out[6], u8 our_out[16]) {
  i32 i = xdpmac_find(c, peer);
  if (i < 0 || !c->used[i]) {
    return 0;
  }
  bytes_memcpy(mac_out, c->mac[i], 6);
  bytes_memcpy(our_out, c->our[i], 16);
  return 1;
}
