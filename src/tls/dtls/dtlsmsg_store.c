#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_put.h"
#include "tls/dtls/dtlsmsg_impl.h"

/* The bytes of held messages, and the map of which have arrived. */

void dtlsmsg_clear(dtlsmsg* m) {
  for (usz i = 0; i < DTLSMSG_SLOTS; i++) {
    m->slot[i].live = 0;
  }
  m->used = 0;
}

static int dtlsmsg_held(const dtlsmsg* m, u32 i) {
  return m->map[i / 8] >> (i % 8) & 1;
}

static int dtlsmsg_fits(const dtlsmsg* m, u32 len) {
  return DTLSMSG_HDR + len <= DTLSMSG_ARENA - m->used;
}

/* It is waited for, and would fit if nothing else was held. */
static int dtlsmsg_may_clear(const dtlsmsg* m, const dtlsmsg_frag* f) {
  return f->seq == m->next && f->len <= DTLSMSG_ARENA - DTLSMSG_HDR;
}

/* Room for f's message. Only the message that is waited for may take the
 * place of the ones queued behind it; they are then sent again. */
static int dtlsmsg_room(dtlsmsg* m, const dtlsmsg_frag* f) {
  if (dtlsmsg_may_clear(m, f) && !dtlsmsg_fits(m, f->len)) {
    dtlsmsg_clear(m);
  }
  return dtlsmsg_fits(m, f->len);
}

/* The place after a message of len bytes at at: messages begin on whole
 * octets of the map, so dtlsmsg_open clears it by octets. Anyone can make it
 * do that once per 13-byte fragment (dtlsmsg_replace). */
static u32 dtlsmsg_end(u32 at, u32 len) {
  return (at + DTLSMSG_HDR + len + 7) & ~7u;
}

static void dtlsmsg_header(u8* h, const dtlsmsg_frag* f) {
  h[0] = f->type;
  dtls_set24(h + 1, f->len);
  be_put_be16(h + 4, (u16)f->seq);
  dtls_set24(h + 6, 0);
  dtls_set24(h + 9, f->len);
}

int dtlsmsg_open(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  if (!dtlsmsg_room(m, f)) {
    return 0;
  }
  *s = (dtlsmsg_slot){
      .at    = m->used,
      .len   = f->len,
      .epoch = f->epoch,
      .type  = f->type,
      .live  = 1};
  m->used = dtlsmsg_end(s->at, f->len);
  bytes_memset(m->map + s->at / 8, 0, (m->used - s->at) / 8);
  dtlsmsg_header(m->buf + s->at, f);
  return 1;
}

/* Every byte of f already held has the value f gives it (RFC 9147 5.5). */
static int dtlsmsg_same(
    const dtlsmsg* m, const dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  u32 at   = s->at + DTLSMSG_HDR + f->off;
  u8  diff = 0;
  for (u32 i = 0; i < f->flen; i++) {
    diff |= dtlsmsg_held(m, at + i) ? (u8)(m->buf[at + i] ^ f->p[i]) : 0;
  }
  return diff == 0;
}

int dtlsmsg_agrees(
    const dtlsmsg* m, const dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  return s->type == f->type && s->len == f->len && dtlsmsg_same(m, s, f);
}

static int dtlsmsg_in_order(
    const dtlsmsg* m, const dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  return f->seq == m->next && f->off == s->got;
}

int dtlsmsg_store(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f) {
  u32 at = s->at + DTLSMSG_HDR + f->off;
  int rc = dtlsmsg_in_order(m, s, f) ? DTLSMSG_KEPT : DTLSMSG_GAP;
  for (u32 i = 0; i < f->flen; i++) {
    s->got += !dtlsmsg_held(m, at + i);
    m->map[(at + i) / 8] |= (u8)(1u << ((at + i) % 8));
    m->buf[at + i] = f->p[i];
  }
  return rc;
}
