#include "common/bytes/util/ct.h"
#include "transport/conn/path/mpath/mpath.h"

/* RFC 10069 3.4: the paths that were freed without the client's
 * PATH_ABANDON. */

/* d is path_id's and waits for the client's PATH_ABANDON. */
static int mpath_dead_open(const mpath_dead* d, u64 path_id) {
  return d->used && d->id == path_id && !d->until_ms;
}

void mpath_dead_answered(mpath* m, u64 path_id, u64 now_ms) {
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    if (mpath_dead_open(&m->dead[i], path_id)) {
      m->dead[i].until_ms = now_ms + m->dead[i].keep_ms;
    }
  }
}

/* The first entry of dead not in use, or WIRED_PATH_SLOTS. */
static int mpath_dead_free(const mpath* m) {
  int i = 0;
  while (i < WIRED_PATH_SLOTS && m->dead[i].used) {
    i++;
  }
  return i;
}

int mpath_dead_room(const mpath* m) {
  return mpath_dead_free(m) < WIRED_PATH_SLOTS;
}

mpath_dead* mpath_bury(mpath* m, int slot) {
  const mpath_slot* s = &m->slot[slot];
  int               i = mpath_dead_free(m);
  if (i == WIRED_PATH_SLOTS) {
    return 0;
  }
  m->dead[i] = (mpath_dead){.id = s->id, .used = 1, .keep_ms = s->keep_ms};
  return &m->dead[i];
}

int mpath_dead_timed(const mpath* m) {
  int hit = 0;
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    hit |= m->dead[i].until_ms != 0;
  }
  return hit;
}

static int mpath_dead_over(const mpath_dead* d, u64 now_ms) {
  return d->until_ms && now_ms >= d->until_ms;
}

void mpath_dead_expire(mpath* m, u64 now_ms) {
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    if (mpath_dead_over(&m->dead[i], now_ms)) {
      m->dead[i] = (mpath_dead){0};
    }
  }
}

static int mpath_dead_is(const mpath_dead* d, int k, wired_span cid) {
  return d->cid_len[k] && d->cid_len[k] == cid.n &&
         ct_diffn(d->cid[k], cid.p, cid.n) == 0;
}

int mpath_dead_has(const mpath* m, wired_span cid) {
  int hit = 0;
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    hit |= mpath_dead_is(&m->dead[i], 0, cid);
    hit |= mpath_dead_is(&m->dead[i], 1, cid);
  }
  return hit;
}
