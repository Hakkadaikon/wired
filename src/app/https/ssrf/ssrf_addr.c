#include "app/https/ssrf/ssrf.h"
#include "common/bytes/util/be.h"

/* A prefix of at most 32 bits (every IPv6 prefix here is that short):
 * the leading octets and the prefix length (1..32). */
typedef struct {
  u8 p[4];
  u8 bits;
} ssrf_pfx;

/* Not global unicast, private, or in the denied list (Go net/netip terms),
 * flattened for IPv4. 255.255.255.255 falls in 240/4. */
static const ssrf_pfx ssrf_v4_deny[] = {
    {{0, 0, 0, 0}, 8},      /* this network, 0.0.0.0 */
    {{10, 0, 0, 0}, 8},     /* RFC 1918 */
    {{100, 64, 0, 0}, 10},  /* RFC 6598 CGNAT */
    {{127, 0, 0, 0}, 8},    /* loopback */
    {{169, 254, 0, 0}, 16}, /* link-local, cloud metadata */
    {{172, 16, 0, 0}, 12},  /* RFC 1918 */
    {{192, 0, 0, 0}, 24},   /* IETF protocol assignments */
    {{192, 168, 0, 0}, 16}, /* RFC 1918 */
    {{198, 18, 0, 0}, 15},  /* benchmarking */
    {{224, 0, 0, 0}, 4},    /* multicast */
    {{240, 0, 0, 0}, 4},    /* reserved, broadcast */
};

/* RFC 4291 2.4 global unicast */
static const ssrf_pfx ssrf_v6_global = {{0x20, 0, 0, 0}, 3};

/* inside 2000::/3: tunnels to IPv4 and documentation */
static const ssrf_pfx ssrf_v6_deny[] = {
    {{0x20, 0x01, 0x00, 0x00}, 32}, /* Teredo */
    {{0x20, 0x01, 0x0d, 0xb8}, 32}, /* documentation */
    {{0x20, 0x02, 0, 0}, 16},       /* 6to4 */
};

static int ssrf_in_pfx(const u8* a, const ssrf_pfx* x) {
  u32 mask = 0xffffffffu << (32 - x->bits);
  return ((be_get_be32(a) ^ be_get_be32(x->p)) & mask) == 0;
}

static int ssrf_any(const u8* a, const ssrf_pfx* t, usz n) {
  for (usz i = 0; i < n; i++) {
    if (ssrf_in_pfx(a, &t[i])) {
      return 1;
    }
  }
  return 0;
}

static int ssrf_v4_ok(const u8* a) {
  return !ssrf_any(a, ssrf_v4_deny, sizeof ssrf_v4_deny / sizeof(ssrf_pfx));
}

static int ssrf_v6_ok(const u8* a) {
  return ssrf_in_pfx(a, &ssrf_v6_global) &&
         !ssrf_any(a, ssrf_v6_deny, sizeof ssrf_v6_deny / sizeof(ssrf_pfx));
}

int ssrf_addr_ok(const sockaddr* sa, u16 family) {
  if (family == WIRED_AF_INET) {
    return ssrf_v4_ok(sa->addr + 12);
  }
  return family == WIRED_AF_INET6 && ssrf_v6_ok(sa->addr);
}
