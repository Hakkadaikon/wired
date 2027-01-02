#include "tls/dtls/dtlsmsg.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlsmsg_impl.h"

static void dtlsmsg_read(const u8* p, dtlsmsg_frag* f) {
  f->type = p[0];
  f->len  = dtls_get24(p + 1);
  f->seq  = be_get_be16(p + 4);
  f->off  = dtls_get24(p + 6);
  f->flen = dtls_get24(p + 9);
  f->p    = p + DTLSMSG_HDR;
}

static int dtlsmsg_frag_fits(const dtlsmsg_frag* f, usz left) {
  return f->flen <= left && f->off <= f->len && f->flen <= f->len - f->off;
}

/* RFC 5246 6.2.1: no empty fragment, except of an empty message. */
static int dtlsmsg_frag_empty(const dtlsmsg_frag* f) {
  return f->flen == 0 && f->len > 0;
}

static int dtlsmsg_frag_ok(const dtlsmsg_frag* f, usz left) {
  return dtlsmsg_frag_fits(f, left) && !dtlsmsg_frag_empty(f);
}

int dtlsmsg_take(wired_span rec, usz* at, dtlsmsg_frag* f) {
  if (rec.n - *at < DTLSMSG_HDR) {
    return 0;
  }
  dtlsmsg_read(rec.p + *at, f);
  if (!dtlsmsg_frag_ok(f, rec.n - *at - DTLSMSG_HDR)) {
    return 0;
  }
  *at += DTLSMSG_HDR + f->flen;
  return 1;
}

void dtlsmsg_init(dtlsmsg* m) { bytes_memset(m, 0, sizeof *m); }

void dtlsmsg_seek(dtlsmsg* m, u32 seq) {
  dtlsmsg_clear(m);
  m->next = seq;
}

static dtlsmsg_slot* dtlsmsg_at(dtlsmsg* m, u32 seq) {
  return &m->slot[seq % DTLSMSG_SLOTS];
}

int dtlsmsg_empty(const dtlsmsg* m) {
  u8 live = 0;
  for (usz i = 0; i < DTLSMSG_SLOTS; i++) {
    live |= m->slot[i].live;
  }
  return !live;
}

/* No slot yet, or one begun under an older epoch: what came without (or
 * with older) protection never blocks or mixes with the protected form. */
static int dtlsmsg_is_new(const dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  return !s->live || s->epoch < f->epoch;
}

static int dtlsmsg_join(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  if (s->epoch != f->epoch) {
    return DTLSMSG_REFUSED;
  }
  return dtlsmsg_agrees(m, s, f) ? dtlsmsg_store(m, s, f) : DTLSMSG_CONFLICT;
}

static int dtlsmsg_begin(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  return dtlsmsg_open(m, s, f) ? dtlsmsg_store(m, s, f) : DTLSMSG_REFUSED;
}

static int dtlsmsg_put(dtlsmsg* m, const dtlsmsg_frag* f) {
  dtlsmsg_slot* s = dtlsmsg_at(m, f->seq);
  return dtlsmsg_is_new(s, f) ? dtlsmsg_begin(m, s, f) : dtlsmsg_join(m, s, f);
}

int dtlsmsg_add(dtlsmsg* m, const dtlsmsg_frag* f) {
  if (f->seq < m->next) {
    return DTLSMSG_OLD;
  }
  return f->seq - m->next < DTLSMSG_SLOTS ? dtlsmsg_put(m, f) : DTLSMSG_REFUSED;
}

void dtlsmsg_replace(dtlsmsg* m, const dtlsmsg_frag* f) {
  dtlsmsg_at(m, f->seq)->live = 0;
  dtlsmsg_add(m, f);
}

int dtlsmsg_ready(const dtlsmsg* m, dtlsmsg_whole* out) {
  const dtlsmsg_slot* s = &m->slot[m->next % DTLSMSG_SLOTS];
  if (!s->live || s->got != s->len) {
    return 0;
  }
  out->type  = s->type;
  out->epoch = s->epoch;
  out->raw   = wired_span_of(m->buf + s->at, DTLSMSG_HDR + s->len);
  return 1;
}

void dtlsmsg_pop(dtlsmsg* m, int done) {
  dtlsmsg_at(m, m->next)->live = 0;
  m->next += (u32)done;
  if (dtlsmsg_empty(m)) {
    m->used = 0;
  }
}
