#ifndef MOQURI_IMPL_H
#define MOQURI_IMPL_H

#include "app/moqt/uri/moquri.h"
#include "common/bytes/util/uri.h"

/* Shared by moquri.c (URI, port) and moquri_host.c (octets, host). */

/* Output that counts every byte but stores only what fits in cap. */
typedef struct {
  u8* p;
  usz n;
  usz cap;
} moquri_w;

static inline void moquri_put(moquri_w* w, u8 c) {
  if (w->n < w->cap) {
    w->p[w->n] = c;
  }
  w->n++;
}

static inline void moquri_puts(moquri_w* w, wired_span s) {
  for (usz i = 0; i < s.n; i++) {
    moquri_put(w, s.p[i]);
  }
}

static inline wired_span moquri_cs(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* RFC 3986 3.3-3.5 path / query / fragment octet into the moquri_w at ctx
 * (a bytes_each token reader); 0 when malformed. */
usz moquri_pq_tok(void* ctx, wired_span s, usz i);
/* reg-name host canonical form; 0 when refused. */
int moquri_reg(moquri_w* w, wired_span host);
/* "[" IPv6address "]" canonical form; 0 when refused. */
int moquri_lit(moquri_w* w, wired_span host);

#endif
