/* libFuzzer harness for the RFC 9651 sf-list walk behind
 * WT-Available-Protocols: sfield_next_string over the whole input until
 * end (0) or error (-1), each member decoded into a 256-byte buffer (the
 * request's wt_avail size). Every member must advance the cursor, stay
 * within the input, and decode to no more bytes than it consumed, else
 * abort. The input sits in a heap block of its exact size so ASan sees any
 * over-read. Hosted build only -- mirrors tests/run.c's unity-include
 * style, but this file itself may use the standard library since it lives
 * outside src/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "app/http3/core/sfield/sfield.c"
#include "app/http3/core/sfield/sfield_bare9651.c"
#include "app/http3/core/sfield/sfield_dict.c"
#include "app/http3/core/sfield/sfield_dict_bare.c"
#include "common/bytes/text/utf8.c"

/* One member broke an invariant. */
static int fz_bad(usz before, const sfield_iter* it, usz len) {
  return it->off <= before || it->off > it->n || len > it->off - before;
}

static void fz_walk(const u8* p, size_t n) {
  sfield_iter it;
  u8          buf[256];
  int         r = 1;
  sfield_iter_init(&it, wired_span_of(p, n));
  while (r == 1) {
    wired_obuf out    = obuf_of(buf, sizeof buf);
    usz        before = it.off;
    r                 = sfield_next_string(&it, &out);
    if (r == 1 && fz_bad(before, &it, out.len)) {
      abort();
    }
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8* in = malloc(size); /* exact size; NULL with size == 0 is never read */
  if (in == NULL && size != 0) {
    return 0;
  }
  bytes_memcpy(in, data, size);
  fz_walk(in, size);
  free(in);
  return 0;
}
