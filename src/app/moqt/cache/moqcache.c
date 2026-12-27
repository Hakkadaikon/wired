#include "app/moqt/cache/moqcache_impl.h"

static void moqcache_set_at(moqcache* c, usz off, u32 at);
static void moqcache_number(moqcache* c);
static usz  moqcache_slide(moqcache* c, moqcache_rec r, usz w, usz off);

_Static_assert(
    sizeof(moqcache_rec) == MOQCACHE_HDR,
    "MOQCACHE_HDR is a record header's size");

void moqcache_init(moqcache* c, u8* arena, usz cap) {
  c->arena    = arena;
  c->cap      = u64_min(cap, ~(u32)0);
  c->used     = 0;
  c->recs     = 0;
  c->waste    = 0;
  c->hint_off = 0;
  c->now      = 0;
  c->next_exp = ~(u64)0;
  c->gone_at  = 0;
  bytes_memset(c->gone, 0, sizeof c->gone);
}

/* ----- removing records ----- */

static void moqcache_set_at(moqcache* c, usz off, u32 at) {
  bytes_memcpy(
      c->arena + off + __builtin_offsetof(moqcache_rec, at), &at, sizeof at);
}

/* Marks the records of the index entries [i, end) removed. The caller takes
 * the entries out: moqcache_unlist, or one moqcache_squeeze for many
 * groups. */
void moqcache_condemn(moqcache* c, usz i, usz end) {
  for (; i < end; i++) {
    moqcache_set_at(c, c->idx[i], MOQCACHE_CONDEMNED);
    c->waste += moqcache_rec_need(moqcache_rec_at(c, c->idx[i]));
  }
}

/* Replaces the group of Objects at [i, end) by its tombstone, written over
 * the record at i so it keeps the group's place in the eviction order; the
 * others are condemned. */
void moqcache_entomb(moqcache* c, usz i, usz end) {
  moqcache_rec r = moqcache_rec_at(c, c->idx[i]);
  moqcache_rec t = moqcache_tomb(r.tag, r.group);
  t.object       = r.len;
  c->waste += r.len;
  bytes_memcpy(c->arena + c->idx[i], &t, sizeof t);
  moqcache_condemn(c, i + 1, end);
}

/* Takes the condemned entries [i, end) out of the index; the bytes of their
 * records wait for the next moqcache_squeeze, unless no record is left. */
void moqcache_unlist(moqcache* c, usz i, usz end) {
  for (; end < c->recs; end++) {
    c->idx[i++] = c->idx[end];
  }
  c->recs = i;
  if (i == 0) {
    c->used  = 0;
    c->waste = 0;
  }
}

/* Every record that stays learns the index entry it will have. */
static void moqcache_number(moqcache* c) {
  u32 n = 0;
  for (usz i = 0; i < c->recs; i++) {
    if (moqcache_rec_at(c, c->idx[i]).at != MOQCACHE_CONDEMNED) {
      moqcache_set_at(c, c->idx[i], n++);
    }
  }
  c->recs = n;
}

/* Moves the record r at off down to w, a tombstone without the bytes behind
 * it; its size there. */
static usz moqcache_slide(moqcache* c, moqcache_rec r, usz w, usz off) {
  usz sz       = moqcache_rec_need(r);
  r.object     = moqcache_dead(r) ? 0 : r.object;
  c->idx[r.at] = (u32)w;
  bytes_memcpy(c->arena + w, &r, MOQCACHE_HDR);
  bytes_move_down(
      c->arena + w + MOQCACHE_HDR, c->arena + off + MOQCACHE_HDR,
      sz - MOQCACHE_HDR);
  return sz;
}

/* Reclaims the waste, sliding the records held down; the index keeps its
 * order, loses the condemned entries still in it and gets the new
 * offsets. */
void moqcache_squeeze(moqcache* c) {
  usz w = 0, off = 0;
  moqcache_number(c);
  while (off < c->used) {
    moqcache_rec r = moqcache_rec_at(c, off);
    if (r.at != MOQCACHE_CONDEMNED) {
      w += moqcache_slide(c, r, w, off);
    }
    off += moqcache_rec_size(r);
  }
  c->used  = w;
  c->waste = 0;
}

void moqcache_release(moqcache* c, u64 tag) {
  usz i   = moqcache_group_at(c, tag, 0);
  usz end = moqcache_group_end(c, tag, ~(u64)0);
  moqcache_condemn(c, i, end);
  moqcache_unlist(c, i, end);
}

/* ----- adding one ----- */

/* The arena can hold r's group with need bytes more. While there is room it
 * can; the group's records are only passed when the cache is full. */
int moqcache_whole_fits(const moqcache* c, moqcache_rec r, usz need) {
  usz end;
  if (moqcache_has_room(c, need)) {
    return 1;
  }
  end = moqcache_group_end(c, r.tag, r.group);
  for (usz i = moqcache_group_at(c, r.tag, r.group); i < end; i++) {
    need += moqcache_rec_size(moqcache_rec_at(c, c->idx[i]));
  }
  return need <= c->cap;
}

/* Appends r (+ len bytes at p); the caller made room. */
void moqcache_write(moqcache* c, moqcache_rec r, const u8* p, usz len) {
  moqcache_index_add(c, r, c->used);
  bytes_memcpy(c->arena + c->used, &r, sizeof r);
  bytes_memcpy(c->arena + c->used + MOQCACHE_HDR, p, len);
  c->used += MOQCACHE_HDR + len;
}
