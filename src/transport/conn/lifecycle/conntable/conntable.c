#include "common/bytes/util/bytes.h"
#include "transport/conn/lifecycle/conntable/conntable_impl.h"

void conntable_init(conntable* t, usz cap) {
  for (usz i = 0; i < cap; i++) {
    t[i].live  = 0;
    t[i].hseed = 0;
  }
  conntable_reindex(t, cap);
}

static int conntable_free_slot(const conntable* t, usz cap) {
  for (usz i = 0; i < cap; i++) {
    if (!t[i].live) {
      return (int)i;
    }
  }
  return -1;
}

static void conntable_put(conntable* slot, int k, wired_span cid) {
  bytes_memcpy(slot->cid[k], cid.p, cid.n);
  slot->cid_len[k] = (u8)cid.n;
}

int conntable_insert(conntable* t, usz cap, const u8* cid, u8 cid_len) {
  if (cid_len > WIRED_MAX_CID_LEN) {
    return -1;
  }
  int slot = conntable_free_slot(t, cap);
  if (slot < 0) {
    return -1;
  }
  bytes_memset(t[slot].cid_len, 0, sizeof t[slot].cid_len);
  conntable_put(&t[slot], 0, wired_span_of(cid, cid_len));
  t[slot].live = 1;
  conntable_reindex(t, cap);
  return slot;
}

void conntable_remove(conntable* t, usz cap, int i) {
  if (i < 0 || (usz)i >= cap) {
    return;
  }
  /* No reindex: a dead slot's stale buckets never match (conntable_match
   * checks live) and the next insert rebuilds the index. */
  t[i].live = 0;
}

/* 1 if i names a slot inside a cap-sized table. */
static int conntable_slot_ok(usz cap, int i) { return i >= 0 && (usz)i < cap; }

/* 1 if slot i is a live one and a CID of n bytes fits. */
static int conntable_set_ok(const conntable* t, usz cap, int i, usz n) {
  return conntable_slot_ok(cap, i) && t[i].live && n <= WIRED_MAX_CID_LEN;
}

int conntable_put_path_cid(
    conntable* t, usz cap, int i, int path, int which, wired_span cid) {
  int k = 1 + 2 * path + which;
  u8  had;
  if (!conntable_set_ok(t, cap, i, cid.n)) {
    return 0;
  }
  had = t[i].cid_len[k];
  conntable_put(&t[i], k, cid);
  if (had) {
    return 2;
  }
  conntable_index_add(t, cap, (usz)i, k);
  return 1;
}

int conntable_set_path_cid(
    conntable* t, usz cap, int i, int path, int which, wired_span cid) {
  int r = conntable_put_path_cid(t, cap, i, path, which, cid);
  if (r == 2) {
    conntable_reindex(t, cap);
  }
  return r != 0;
}
