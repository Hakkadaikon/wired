#include "transport/conn/path/mpath/mpath.h"

#include "common/bytes/util/num.h"

void mpath_init(mpath* m, u32 max_paths, u64 peer_initial) {
  *m              = (mpath){0};
  m->n            = (u8)max_paths;
  m->local_max    = max_paths - 1;
  m->peer_initial = peer_initial;
  m->peer_max     = peer_initial;
  for (u32 i = 0; i < max_paths; i++) {
    m->slot[i] = (mpath_slot){.id = i, .st = MPATH_IDLE};
  }
  m->slot[0].st = MPATH_OPEN;
}

static int mpath_holds(const mpath_slot* s, u64 path_id) {
  return s->st != MPATH_FREE && s->id == path_id;
}

static int mpath_scan(const mpath* m, u64 path_id) {
  for (int i = 0; i < m->n; i++) {
    if (mpath_holds(&m->slot[i], path_id)) {
      return i;
    }
  }
  return MPATH_GONE;
}

int mpath_find(const mpath* m, u64 path_id) {
  return path_id > m->local_max ? MPATH_OVER : mpath_scan(m, path_id);
}

u64 mpath_limit(const mpath* m) { return u64_min(m->local_max, m->peer_max); }

int mpath_peer_max(mpath* m, u64 v) {
  if (v < m->peer_initial || v > MPATH_ID_MAX) {
    return 0;
  }
  m->peer_max = u64_max(m->peer_max, v);
  return 1;
}

int mpath_peer_status(mpath* m, int slot, u64 seq, int backup) {
  mpath_slot* s = &m->slot[slot];
  if (seq < s->peer_status_next) {
    return 0;
  }
  s->peer_status_next = seq + 1;
  s->peer_backup      = (u8)backup;
  return 1;
}

u64 mpath_local_status(mpath* m, int slot, int backup) {
  m->slot[slot].local_backup = (u8)backup;
  return m->slot[slot].local_status_seq++;
}

void mpath_retain(mpath* m, int slot, u64 now_ms, u64 keep_ms) {
  m->slot[slot].st         = MPATH_RETAINED;
  m->slot[slot].free_at_ms = now_ms + keep_ms;
  m->slot[slot].keep_ms    = keep_ms;
}

static void mpath_slot_answered(mpath_slot* s, u64 now_ms) {
  if (!s->abandon_rx) {
    s->abandon_rx = 1;
    s->free_at_ms = now_ms + s->keep_ms;
  }
}

int mpath_peer_abandon(mpath* m, u64 path_id, u64 now_ms) {
  int slot = mpath_find(m, path_id);
  if (slot >= 0) {
    mpath_slot_answered(&m->slot[slot], now_ms);
  } else {
    mpath_dead_answered(m, path_id, now_ms);
  }
  return slot;
}

void mpath_free(mpath* m, int slot) { m->slot[slot] = (mpath_slot){0}; }

/* The first free slot a path may use, or m->n. */
static int mpath_first_free(const mpath* m) {
  int i = 0;
  while (i < m->n && m->slot[i].st != MPATH_FREE) {
    i++;
  }
  return i;
}

int mpath_raise(mpath* m) {
  int i = mpath_first_free(m);
  if (i == m->n || m->local_max == MPATH_ID_MAX) {
    return 0;
  }
  m->slot[i] = (mpath_slot){.id = (u32)++m->local_max, .st = MPATH_IDLE};
  return 1;
}

int mpath_count(const mpath* m, u8 st) {
  int n = 0;
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    n += m->slot[i].st == st;
  }
  return n;
}
