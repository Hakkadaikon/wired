#include "common/bytes/iptext/ipnet.h"

#include "common/bytes/iptext/iptext_impl.h"
#include "common/bytes/util/num.h"

/* Bits in front of an IPv4 address in ::ffff:0:0/96 (RFC 4291 2.5.5.2). */
#define IPNET_V4_AT 96
/* More than any prefix length. */
#define IPNET_BAD_LEN 1000

/* The address s, and how many bits of out->ip stand before it. */
static int ipnet_addr(wired_span s, ipnet* out, u32* at) {
  if (iptext_v6_shaped(s)) {
    *at = 0;
    return iptext_v6_parse(s, out->ip);
  }
  bytes_memset(out->ip, 0, 10);
  bytes_memset(out->ip + 10, 0xff, 2);
  *at = IPNET_V4_AT;
  return iptext_v4_parse(s, out->ip + 12);
}

/* A decimal of 1 to 3 digits, or IPNET_BAD_LEN at least. */
static u32 ipnet_len(wired_span s) {
  u32 v = s.n - 1 < 3 ? 0 : IPNET_BAD_LEN;
  for (usz i = 0; i < u64_min(s.n, 3); i++) {
    u32 d = (u32)ascii_dec(s.p[i]); /* -1 is a large number */
    v     = v * 10 + (u32)u64_min(d, IPNET_BAD_LEN);
  }
  return v;
}

int ipnet_parse(wired_span s, ipnet* out) {
  usz slash = bytes_find(s, 0, '/');
  u32 at    = 0;
  int ok    = ipnet_addr(bytes_sub(s, 0, slash), out, &at);
  u32 bits  = 128 - at;
  if (slash < s.n) {
    bits = ipnet_len(bytes_sub(s, slash + 1, s.n));
  }
  out->bits = (u8)(bits + at);
  return ok && bits <= 128 - at;
}

/* The entry at *at goes to out; *at moves behind its comma. */
static int ipnet_next(wired_span s, usz* at, ipnet* out) {
  usz end = bytes_find(s, *at, ',');
  int ok  = ipnet_parse(bytes_sub(s, *at, end), out);
  *at     = end + 1;
  return ok;
}

static usz ipnet_count(wired_span s) {
  usz n = 1;
  for (usz i = 0; i < s.n; i++) {
    n += s.p[i] == ',';
  }
  return n;
}

static int ipnet_entries(wired_span s, ipnet* out, usz n) {
  int ok = 1;
  usz at = 0;
  for (usz i = 0; i < n; i++) {
    ok &= ipnet_next(s, &at, &out[i]);
  }
  return ok;
}

usz ipnet_list(wired_span s, ipnet* out, usz cap) {
  usz n = ipnet_count(s);
  return n <= cap && ipnet_entries(s, out, n) ? n : 0;
}

/* The bits of octet i the prefix covers. */
static u8 ipnet_mask(const ipnet* net, usz i) {
  usz from = 8 * i;
  if (net->bits <= from) {
    return 0;
  }
  return net->bits - from >= 8 ? 0xff : (u8)(0xff00 >> (net->bits - from));
}

static int ipnet_has(const ipnet* net, const u8* ip) {
  u8 diff = 0;
  for (usz i = 0; i < IPTEXT_V6_LEN; i++) {
    diff |= (net->ip[i] ^ ip[i]) & ipnet_mask(net, i);
  }
  return diff == 0;
}

int ipnet_any(const ipnet* nets, usz n, const u8* ip) {
  int in = 0;
  for (usz i = 0; i < n; i++) {
    in |= ipnet_has(&nets[i], ip);
  }
  return in;
}
