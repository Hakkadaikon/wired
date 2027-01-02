/* libFuzzer harness for the HTTP/1.1 POST head reader (RFC 9112): the input
 * goes to h1post_head whole and byte by byte, from a heap block of exactly
 * its size, so ASan sees a 1-byte over-read. Both must agree, and the views
 * and the body offset must lie inside the input. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/http1/h1/h1post.c"
#include "app/http1/ws/wshs.c"
#include "app/http1/ws/wshs_field.c"
#include "app/http1/ws/wshs_list.c"
#include "app/http1/ws/wshs_origin.c"
#include "app/http1/ws/wshs_pick.c"
#include "app/http1/ws/wshs_resp.c"
#include "common/bytes/text/text.c"
#include "common/fmt/fmt.c"
#include "common/fmt/fmt_emit.c"
#include "common/fmt/fmt_h.c"
#include "common/fmt/fmt_hex.c"
#include "common/fmt/fmt_idx.c"
#include "common/fmt/fmt_split.c"
#include "common/fmt/fmt_vsnprintf.c"
#include "crypto/pki/encoding/pem/pem.c"
#include "crypto/pki/encoding/pem/pem_emit.c"
#include "crypto/symmetric/hash/hash/sha1.c"

static int fz_inside(wired_span s, const u8* p, size_t n) {
  return s.n == 0 || (s.p >= p && s.p + s.n <= p + n);
}

/* What the body code relies on once the head is accepted. */
static void fz_check(const h1post* h, const u8* p, size_t n) {
  if (!fz_inside(h->rq.target, p, n) || !fz_inside(h->rq.host, p, n) ||
      !fz_inside(h->rq.origin, p, n) || h->head_n > n ||
      h->len > H1POST_BODY_MAX + 1 || h->rq.target.p[0] != '/') {
    abort();
  }
}

static void fz_bytewise(const u8* p, size_t size, u16 want) {
  h1post h;
  usz    scan = 0;
  u16    r    = H1POST_MORE;
  for (size_t n = 1; n <= size && r == H1POST_MORE; n++) {
    r = h1post_head(wired_span_of(p, n), &scan, &h);
  }
  if (r != want) {
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8*    p    = malloc(size ? size : 1);
  usz    scan = 0;
  h1post h;
  u16    r;
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  r = h1post_head(wired_span_of(p, size), &scan, &h);
  if (r == H1POST_OK) {
    fz_check(&h, p, size);
  }
  fz_bytewise(p, size, r);
  free(p);
  return 0;
}
