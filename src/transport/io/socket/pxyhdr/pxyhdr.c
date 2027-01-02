#include "transport/io/socket/pxyhdr/pxyhdr.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"
#include "transport/io/socket/pxyhdr/pxyhdr_impl.h"

/* 2.1: the longest line; "PROXY UNKNOWN" CRLF is the shortest. */
#define PXYHDR_V1_MAX 107
#define PXYHDR_V1_MIN 15
/* 2.2: signature, version and command, family, length. */
#define PXYHDR_V2_HEAD 16

static const u8 pxyhdr_sig1[] = {'P', 'R', 'O', 'X', 'Y', ' '};
static const u8 pxyhdr_sig2[] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
                                 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

/* b is as much of sig as it has room for. */
static int pxyhdr_starts(wired_span b, const u8* sig, usz len) {
  usz n = u64_min(b.n, len);
  return bytes_span_eq(bytes_sub(b, 0, n), wired_span_of(sig, n));
}

static int pxyhdr_is1(wired_span b) {
  return pxyhdr_starts(b, pxyhdr_sig1, sizeof pxyhdr_sig1);
}

static int pxyhdr_is2(wired_span b) {
  return pxyhdr_starts(b, pxyhdr_sig2, sizeof pxyhdr_sig2);
}

static int pxyhdr_ends(wired_span b, usz back, u8 c) {
  return b.p[b.n - back] == c;
}

static int pxyhdr_crlf(wired_span b) {
  return pxyhdr_ends(b, 2, '\r') && pxyhdr_ends(b, 1, '\n');
}

/* A line that does not end in CR has two more octets at least. */
static i64 pxyhdr_need1(wired_span b) {
  usz k = 2 - (usz)pxyhdr_ends(b, 1, '\r');
  if (pxyhdr_crlf(b)) {
    return 0;
  }
  return b.n + k <= PXYHDR_V1_MAX ? (i64)k : -1;
}

static i64 pxyhdr_need2(wired_span b) {
  usz whole;
  if (b.n < PXYHDR_V2_HEAD) {
    return PXYHDR_V2_HEAD - (i64)b.n;
  }
  whole = PXYHDR_V2_HEAD + (usz)be_get_be16(b.p + 14);
  return whole <= PXYHDR_MAX ? (i64)(whole - b.n) : -1;
}

/* b has the length of the shortest header there is. */
static i64 pxyhdr_need_of(wired_span b) {
  return pxyhdr_is1(b) ? pxyhdr_need1(b) : pxyhdr_need2(b);
}

static int pxyhdr_begins(wired_span b) {
  return pxyhdr_is1(b) || pxyhdr_is2(b);
}

i64 pxyhdr_need(wired_span b) {
  if (!pxyhdr_begins(b)) {
    return -1;
  }
  return b.n < PXYHDR_V1_MIN ? PXYHDR_V1_MIN - (i64)b.n : pxyhdr_need_of(b);
}

/* 2.2: the address blocks of TCP over IPv4 and over IPv6, source first. */
static int pxyhdr_v2_tcp4(wired_span a, pxyhdr_addr* out) {
  if (a.n < 12) {
    return PXYHDR_BAD;
  }
  pxyhdr_map4(out, a.p);
  out->port = be_get_be16(a.p + 8);
  return PXYHDR_TCP;
}

static int pxyhdr_v2_tcp6(wired_span a, pxyhdr_addr* out) {
  if (a.n < 36) {
    return PXYHDR_BAD;
  }
  bytes_memcpy(out->ip, a.p, 16);
  out->port = be_get_be16(a.p + 32);
  return PXYHDR_TCP;
}

/* 2.2: families up to AF_UNIX and protocols up to DGRAM are assigned. What is
 * not TCP over IP falls back to UNSPEC, whose addresses are not used. */
static int pxyhdr_v2_other(u8 fam) {
  return (fam >> 4) <= 3 && (fam & 15) <= 2 ? PXYHDR_OWN : PXYHDR_BAD;
}

/* TLVs behind the addresses are skipped, as 2.2 allows. */
static int pxyhdr_v2_proxied(wired_span b, pxyhdr_addr* out) {
  wired_span a = bytes_sub(b, PXYHDR_V2_HEAD, b.n);
  if (b.p[13] == 0x11) {
    return pxyhdr_v2_tcp4(a, out);
  }
  if (b.p[13] == 0x21) {
    return pxyhdr_v2_tcp6(a, out);
  }
  return pxyhdr_v2_other(b.p[13]);
}

/* 2.2: version 2, LOCAL (everything behind it is ignored) or PROXY. */
static int pxyhdr_v2(wired_span b, pxyhdr_addr* out) {
  if (b.p[12] == 0x20) {
    return PXYHDR_OWN;
  }
  return b.p[12] == 0x21 ? pxyhdr_v2_proxied(b, out) : PXYHDR_BAD;
}

int pxyhdr_client(wired_span b, pxyhdr_addr* out) {
  return pxyhdr_is1(b) ? pxyhdr_v1(b, out) : pxyhdr_v2(b, out);
}
