#include "tls/dtls/dtlsack.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

static int dtlsack_less(dtlsack_rn a, dtlsack_rn b) {
  return a.epoch != b.epoch ? a.epoch < b.epoch : a.seq < b.seq;
}

static void dtlsack_evict(dtlsack* a) {
  if (a->n == DTLSACK_MAX) {
    bytes_move_down(a->rn, a->rn + 1, (DTLSACK_MAX - 1) * sizeof a->rn[0]);
    a->n--;
  }
}

/* Insertion from the top: numbers mostly arrive ascending. The caller's
 * replay window already refused a number received twice. */
void dtlsack_add(dtlsack* a, dtlsack_rn rn) {
  usz i;
  dtlsack_evict(a);
  i = a->n++;
  while (i > 0 && dtlsack_less(rn, a->rn[i - 1])) {
    a->rn[i] = a->rn[i - 1];
    i--;
  }
  a->rn[i] = rn;
}

usz dtlsack_write(const dtlsack* a, u8 out[DTLSACK_LEN]) {
  be_put_be16(out, (u16)(16 * a->n));
  for (usz i = 0; i < a->n; i++) {
    be_put_be64(out + 2 + 16 * i, a->rn[i].epoch);
    be_put_be64(out + 10 + 16 * i, a->rn[i].seq);
  }
  return 2 + 16 * a->n;
}

static int dtlsack_framed(wired_span b) {
  return b.n >= 2 && be_get_be16(b.p) == b.n - 2;
}

int dtlsack_parse(wired_span body, wired_span* list) {
  if (!dtlsack_framed(body) || (body.n - 2) % 16) {
    return 0;
  }
  *list = wired_span_of(body.p + 2, body.n - 2);
  return 1;
}

dtlsack_rn dtlsack_at(wired_span list, usz i) {
  const u8* p = list.p + 16 * i;
  return (dtlsack_rn){be_get_be64(p), be_get_be64(p + 8)};
}
