#include "app/webrtc/ice/icelite.h"

/* Addresses that are no host candidates (RFC 8445 5.1.1.1). */

typedef struct {
  u8 v6;
  u8 bits; /* how many of pre count */
  u8 pre[16];
} icelite_range;

/* 127.0.0.0/8 and ::1. */
static const icelite_range icelite_loop[2] = {
    {0, 8, {127}}, {1, 128, {[15] = 1}}};

/* The unspecified addresses, IPv4 within IPv6 (compatible and mapped),
 * link-local and site-local. RFC 8445 forbids link-local next to an address
 * that hides its interface; here none has a zone to be reached in. */
static const icelite_range icelite_unfit[5] = {
    {0, 8, {0}},
    {1, 96, {0}},
    {1, 96, {[10] = 0xff, 0xff}},
    {1, 10, {0xfe, 0x80}},
    {1, 10, {0xfe, 0xc0}}};

static int icelite_within(const icelite_range* r, const rtcaddr* a) {
  u8 diff = 0;
  for (usz i = 0; i < r->bits; i++) {
    diff |= (u8)((a->addr[i / 8] ^ r->pre[i / 8]) & 0x80 >> i % 8);
  }
  return !diff && a->v6 == r->v6;
}

static int icelite_in_any(const icelite_range* r, usz n, const rtcaddr* a) {
  int in = 0;
  for (usz i = 0; i < n; i++) {
    in |= icelite_within(&r[i], a);
  }
  return in;
}

int icelite_host_ok(const rtcaddr* a, int loopback) {
  if (icelite_in_any(icelite_loop, 2, a)) {
    return loopback != 0;
  }
  return !icelite_in_any(icelite_unfit, 5, a);
}
