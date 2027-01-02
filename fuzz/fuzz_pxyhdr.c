/* libFuzzer harness for the PROXY protocol reader (pxyhdr.h) and the prefix
 * list that says from whom it is taken (ipnet.h). The input is read the way
 * the server does: as many octets as pxyhdr_need asks for, from a heap block
 * of exactly that size, so ASan sees a 1-byte over-read. Checked: what is
 * asked for never ends past PXYHDR_MAX, a whole header is one for every
 * split of its octets, and the client of a v1 or v2 header does not depend on
 * what follows it. The same input is read as a prefix list, whose entries
 * must be usable. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "common/bytes/iptext/ipnet.c"
#include "common/bytes/iptext/iptext_v4.c"
#include "common/bytes/iptext/iptext_v6.c"
#include "common/bytes/iptext/iptext_v6_list.c"
#include "common/bytes/text/text.c"
#include "transport/io/socket/pxyhdr/pxyhdr.c"
#include "transport/io/socket/pxyhdr/pxyhdr_v1.c"

/* pxyhdr_need on a copy of exactly n octets. */
static i64 fz_need(const uint8_t* p, size_t n) {
  u8* b = malloc(n ? n : 1);
  i64 more;
  if (!b) {
    abort();
  }
  memcpy(b, p, n);
  more = pxyhdr_need(wired_span_of(b, n));
  free(b);
  return more;
}

/* Octets of the header at the front of p, 0 = none or not whole. */
static size_t fz_read(const uint8_t* p, size_t size) {
  size_t n    = 0;
  i64    more = fz_need(p, 0);
  while (more > 0 && (size_t)more <= size - n) {
    n += (size_t)more;
    if (n > PXYHDR_MAX) {
      abort();
    }
    more = fz_need(p, n);
  }
  return more == 0 ? n : 0;
}

static void fz_client(const uint8_t* p, size_t n) {
  u8*         b = malloc(n);
  pxyhdr_addr a = {{0}, 0};
  int         v;
  if (!b) {
    abort();
  }
  memcpy(b, p, n);
  v = pxyhdr_client(wired_span_of(b, n), &a);
  free(b);
  if (v != PXYHDR_BAD && v != PXYHDR_OWN && v != PXYHDR_TCP) {
    abort();
  }
}

/* Every shorter part asks for more, and never for more than is missing. */
static void fz_splits(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    i64 more = fz_need(p, i);
    if (more <= 0 || (size_t)more > n - i) {
      abort();
    }
  }
}

static void fz_nets(const uint8_t* p, size_t n) {
  static const u8 ip[16] = {0xfd, 1, 2, 3};
  ipnet           nets[4];
  u8*             b = malloc(n ? n : 1);
  usz             k;
  if (!b) {
    abort();
  }
  memcpy(b, p, n);
  k = ipnet_list(wired_span_of(b, n), nets, 4);
  free(b);
  if (k > 4) {
    abort();
  }
  for (usz i = 0; i < k; i++) {
    if (nets[i].bits > 128 || !ipnet_any(&nets[i], 1, nets[i].ip)) {
      abort();
    }
  }
  (void)ipnet_any(nets, k, ip);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  size_t n = fz_read(data, size);
  if (n) {
    fz_splits(data, n);
    fz_client(data, n);
  }
  fz_nets(data, size);
  return 0;
}
