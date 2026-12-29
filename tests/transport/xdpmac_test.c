#include "transport/io/xdp/xdpmac/xdpmac.h"

#include "test.h"

/* Distinct 16-byte keys fd00::(n+1); a few rotating buffers, so two calls
 * can sit in one expression. */
static const u8* xm_ip(u32 n) {
  static u8  b[4][16];
  static u32 k;
  u8*        p = b[k++ % 4];
  bytes_memset(p, 0, 16);
  p[0] = 0xfd;
  be_put_be32(p + 12, n + 1);
  return p;
}

/* Our address for every test entry. */
static const u8 xm_our[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0,
                              0,    0, 0, 0, 0, 0, 0, 0x99};
static u8       xm_got_our[16];

/* A fixed hash key, so that every run sees the same slots. */
static const u8 xm_key[16] = {0x3c, 0x91, 0x07, 0xe2, 0x5a, 0xbf, 0x18, 0x64,
                              0xd3, 0x2e, 0x79, 0x80, 0xc5, 0x46, 0xfa, 0x1b};

static void xm_mac(u32 n, u8 out[6]) {
  for (u32 i = 0; i < 6; i++) {
    out[i] = (u8)(n + i);
  }
}

/* learn then lookup returns 1 and the learned MAC. */
static void test_xdpmac_learn_then_lookup(void) {
  static xdpmac c;
  u8            mac[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
  u8            got[6] = {0};
  xdpmac_init(&c, xm_key);
  xdpmac_learn(&c, xm_ip(0), mac, xm_our);
  CHECK(xdpmac_lookup(&c, xm_ip(0), got, xm_got_our) == 1);
  for (u32 i = 0; i < 6; i++) {
    CHECK(got[i] == mac[i]);
  }
}

/* an ip never learned misses (0), and mac_out is untouched. */
static void test_xdpmac_miss(void) {
  static xdpmac c;
  u8            got[6] = {0x55, 0x55, 0x55, 0x55, 0x55, 0x55};
  xdpmac_init(&c, xm_key);
  CHECK(xdpmac_lookup(&c, xm_ip(0), got, xm_got_our) == 0);
  for (u32 i = 0; i < 6; i++) {
    CHECK(got[i] == 0x55);
  }
}

/* re-learning the same ip updates the MAC in place (no second slot). */
static void test_xdpmac_relearn_updates(void) {
  static xdpmac c;
  u8            a[6] = {1, 1, 1, 1, 1, 1};
  u8            b[6] = {2, 2, 2, 2, 2, 2};
  u8            got[6];
  xdpmac_init(&c, xm_key);
  xdpmac_learn(&c, xm_ip(0), a, xm_our);
  xdpmac_learn(&c, xm_ip(0), b, xm_our);
  CHECK(xdpmac_lookup(&c, xm_ip(0), got, xm_got_our) == 1);
  for (u32 i = 0; i < 6; i++) {
    CHECK(got[i] == 2);
  }
}

static u32 xm_used(const xdpmac* c) {
  u32 n = 0;
  for (u32 i = 0; i < XDPMAC_CAP; i++) {
    n += c->used[i];
  }
  return n;
}

/* RFC 10069: every connection may have WIRED_PATH_SLOTS client addresses, all
 * of them in use. */
static void test_xdpmac_mp_cap(void) {
  static xdpmac c;
  u8            mac[6];
  u8            got[6];
  xdpmac_init(&c, xm_key);
  for (u32 n = 0; n < XDPMAC_PEERS; n++) {
    xm_mac(n, mac);
    xdpmac_learn(&c, xm_ip(n), mac, xm_our);
  }
  CHECK(XDPMAC_PEERS >= WIRED_CONNTABLE_CAP * WIRED_PATH_SLOTS);
  CHECK(xm_used(&c) == XDPMAC_PEERS);
  for (u32 n = 0; n < XDPMAC_PEERS; n++) {
    CHECK(xdpmac_lookup(&c, xm_ip(n), got, xm_got_our) == 1);
    CHECK(got[0] == (u8)n);
  }
}

/* More peers whose search starts at one slot than its window holds. */
#define XM_MATES (XDPMAC_WINDOW + 8)

/* The first XM_MATES peers, counted up from peer from, whose search starts at
 * slot home. */
static void xm_mates(const xdpmac* c, u32 home, u32 from, u32* mate) {
  for (u32 k = 0; k < XM_MATES; from++) {
    if (xdpmac_home(c, xm_ip(from)) == home) {
      mate[k++] = from;
    }
  }
}

static u32 xm_mates_held(const xdpmac* c, const u32* mate, u32 n) {
  u8  got[6];
  u32 held = 0;
  for (u32 k = 0; k < n; k++) {
    held += (u32)xdpmac_lookup(c, xm_ip(mate[k]), got, xm_got_our);
  }
  return held;
}

/* A full window holds XDPMAC_WINDOW peers. Every new one, and every one that
 * comes back, takes the place of exactly one of them. The free slot behind the
 * window and the peer after it stay as they are. */
static void xm_window_full(u32 home) {
  static xdpmac c;
  static u32    mate[XM_MATES], near[XM_MATES];
  u32           behind = (home + XDPMAC_WINDOW + 1) % XDPMAC_CAP;
  u8            mac[6] = {0}, got[6];
  xdpmac_init(&c, xm_key);
  xm_mates(&c, home, 0, mate);
  xm_mates(&c, behind, 0, near);
  xdpmac_learn(&c, xm_ip(near[0]), mac, xm_our);
  for (u32 k = 0; k < XDPMAC_WINDOW; k++) {
    xdpmac_learn(&c, xm_ip(mate[k]), mac, xm_our);
    CHECK(xm_mates_held(&c, mate, k + 1) == k + 1);
  }
  for (u32 r = 0; r < 5 * XM_MATES; r++) {
    u32 k = (r + XDPMAC_WINDOW) % XM_MATES;
    xm_mac(r, mac);
    xdpmac_learn(&c, xm_ip(mate[k]), mac, xm_our);
    CHECK(xdpmac_lookup(&c, xm_ip(mate[k]), got, xm_got_our) == 1);
    CHECK(got[0] == (u8)r);
    CHECK(xm_mates_held(&c, mate, XM_MATES) == XDPMAC_WINDOW);
    CHECK(xm_used(&c) == XDPMAC_WINDOW + 1);
  }
  CHECK(xm_mates_held(&c, near, 1) == 1);
}

/* From slot 0, and where the window wraps. */
static void test_xdpmac_window_full(void) {
  xm_window_full(0);
  xm_window_full(XDPMAC_CAP - 5);
}

/* Peers that share a full window do not keep evicting each other: eight new
 * ones in a row are all held. */
static void test_xdpmac_full_keeps_newest(void) {
  static xdpmac c;
  static u32    mate[XM_MATES];
  u8            mac[6] = {0};
  xdpmac_init(&c, xm_key);
  xm_mates(&c, 7, 0, mate);
  for (u32 k = 0; k < XM_MATES; k++) {
    xdpmac_learn(&c, xm_ip(mate[k]), mac, xm_our);
  }
  CHECK(xm_mates_held(&c, mate + XDPMAC_WINDOW, 8) == 8);
}

/* The slot depends on both halves of the key: peers that share one under a key
 * are spread under a key that differs in either half. */
static void test_xdpmac_key_moves_slots(void) {
  static xdpmac a, b;
  static u32    mate[XM_MATES];
  xdpmac_init(&a, xm_key);
  xm_mates(&a, 9, 0, mate);
  for (u32 half = 0; half < 2; half++) {
    u8  key[16];
    u32 same = 0;
    bytes_memcpy(key, xm_key, 16);
    key[8 * half + 3] ^= 0x10;
    xdpmac_init(&b, key);
    for (u32 k = 1; k < XM_MATES; k++) {
      same +=
          xdpmac_home(&b, xm_ip(mate[k])) == xdpmac_home(&b, xm_ip(mate[0]));
    }
    CHECK(same < XM_MATES / 4);
  }
}

/* The reference: every peer of a pool, with what was learned last. */
#define XM_POOL (3 * XDPMAC_CAP)
typedef struct {
  u8  ip[16], our[16], mac[6];
  int known;
} xm_ref;
static xm_ref g_xm_ref[XM_POOL];
static u32    g_xm_seed;

static u32 xm_rnd(u32 mod) {
  g_xm_seed = g_xm_seed * 1664525u + 1013904223u;
  return (g_xm_seed >> 8) % mod;
}

/* Peer n of the pool: IPv4 (v4-mapped), IPv6 of one /64, or IPv6 of a /64 of
 * its own; all distinct. */
static void xm_pool(void) {
  for (u32 n = 0; n < XM_POOL; n++) {
    u8* p = g_xm_ref[n].ip;
    bytes_memset(&g_xm_ref[n], 0, sizeof g_xm_ref[n]);
    if (n % 3 == 0) {
      p[10] = p[11] = 0xff;
      be_put_be32(p + 12, 0x0a000000u + n);
      continue;
    }
    p[0] = 0x20;
    p[1] = (u8)n % 3;
    be_put_be32(p + (n % 3 == 1 ? 12 : 4), n);
  }
}

/* The cache knows of peer r nothing but what was learned last, if it still
 * does. */
static int xm_agrees(const xdpmac* c, const xm_ref* r, u32* held) {
  u8  mac[6], our[16];
  int hit = xdpmac_lookup(c, r->ip, mac, our);
  *held += (u32)hit;
  return !hit || (r->known && ct_diffn(mac, r->mac, 6) == 0 &&
                  ct_diffn(our, r->our, 16) == 0);
}

/* Every used slot holds a peer a lookup finds: as many found as used. */
static void xm_check_all(const xdpmac* c) {
  u32 held = 0;
  int ok   = 1;
  for (u32 n = 0; n < XM_POOL; n++) {
    ok &= xm_agrees(c, &g_xm_ref[n], &held);
  }
  CHECK(ok);
  CHECK(held == xm_used(c));
}

static void xm_learn_random(xdpmac* c, u32 pool) {
  xm_ref* r    = &g_xm_ref[xm_rnd(pool)];
  u32     held = 0;
  for (u32 i = 0; i < 16; i++) {
    r->our[i]     = (u8)xm_rnd(256);
    r->mac[i % 6] = (u8)xm_rnd(256);
  }
  r->known = 1;
  xdpmac_learn(c, r->ip, r->mac, r->our);
  CHECK(xm_agrees(c, r, &held) && held == 1);
}

/* Random learning and lookups against the reference, first from few enough
 * peers that none is evicted, then from three times as many as fit. */
static void test_xdpmac_random_matches_reference(void) {
  static xdpmac c;
  u32           held = 0, known = 0;
  g_xm_seed = 1;
  xm_pool();
  xdpmac_init(&c, xm_key);
  for (u32 i = 0; i < 4 * XDPMAC_CAP; i++) {
    xm_learn_random(&c, XDPMAC_PEERS / 2);
    CHECK(xm_agrees(&c, &g_xm_ref[xm_rnd(XM_POOL)], &held));
  }
  for (u32 n = 0; n < XDPMAC_PEERS / 2; n++) {
    known += (u32)g_xm_ref[n].known;
  }
  CHECK(xm_used(&c) == known);
  xm_check_all(&c);
  for (u32 i = 0; i < 16 * XDPMAC_CAP; i++) {
    xm_learn_random(&c, XM_POOL);
    CHECK(xm_agrees(&c, &g_xm_ref[xm_rnd(XM_POOL)], &held));
    if (i % (2 * XDPMAC_CAP) == 0) {
      xm_check_all(&c);
    }
  }
  xm_check_all(&c);
  CHECK(xm_used(&c) == XDPMAC_CAP);
}

/* The lookup also returns the address the peer sent to, and a v4-mapped
 * key never matches the IPv6 key with the same last four bytes. */
static void test_xdpmac_our_address_and_family(void) {
  static const u8 v4[16]   = {0, 0, 0,    0,    0, 0, 0, 0,
                              0, 0, 0xff, 0xff, 0, 0, 0, 1};
  static const u8 our4[16] = {0, 0, 0,    0,    0,  0, 0, 0,
                              0, 0, 0xff, 0xff, 10, 0, 0, 1};
  static xdpmac   c;
  u8              mac[6] = {7, 7, 7, 7, 7, 7};
  u8              got[6];
  xdpmac_init(&c, xm_key);
  xdpmac_learn(&c, v4, mac, our4);
  CHECK(xdpmac_lookup(&c, v4, got, xm_got_our) == 1);
  CHECK(ct_diffn(xm_got_our, our4, 16) == 0);
  CHECK(xdpmac_lookup(&c, xm_ip(0), got, xm_got_our) == 0);
}

void test_xdpmac(void) {
  test_xdpmac_learn_then_lookup();
  test_xdpmac_our_address_and_family();
  test_xdpmac_miss();
  test_xdpmac_relearn_updates();
  test_xdpmac_window_full();
  test_xdpmac_full_keeps_newest();
  test_xdpmac_mp_cap();
  test_xdpmac_key_moves_slots();
  test_xdpmac_random_matches_reference();
}
