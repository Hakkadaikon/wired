#include "transport/conn/lifecycle/conn/demux.h"
#include "transport/conn/lifecycle/conntable/conntable_impl.h"

/* 1 if slot has a CID k. The first Initial's may be empty (RFC 9000 7.2 does
 * not allow that); it then counts only until the slot has one of ours. */
static int conntable_has(const conntable* slot, int k) {
  return slot->cid_len[k] || (k == 0 && !slot->cid_len[1]);
}

static int conntable_is(const conntable* slot, int k, wired_span want) {
  return conntable_has(slot, k) &&
         demux_match(want, wired_span_of(slot->cid[k], slot->cid_len[k]));
}

/* Which of slot's CIDs want is, CONNTABLE_IDS when none. */
static int conntable_id_of(const conntable* slot, wired_span want) {
  int k = 0;
  while (k < CONNTABLE_IDS && !conntable_is(slot, k, want)) {
    k++;
  }
  return k;
}

/* The same; a free slot has none. */
static int conntable_match(const conntable* slot, wired_span want) {
  return slot->live ? conntable_id_of(slot, want) : CONNTABLE_IDS;
}

/* FNV-1a over the CID, keyed by the table's random seed (conntable_seed) and
 * finished with the murmur3 fmix32 avalanche, so a client cannot precompute
 * Initial DCIDs that share a bucket. Not a PRF: an attacker who learns the
 * buckets (e.g. by timing) can still cluster them, bounded by the probe
 * chain (see conntable.h). */
static u32 conntable_hash(wired_span c, u32 seed) {
  u32 h = (2166136261u ^ seed) ^ (u32)c.n;
  for (usz i = 0; i < c.n; i++) {
    h = (h ^ c.p[i]) * 16777619u;
  }
  h ^= h >> 16;
  h *= 0x85EBCA6Bu;
  h ^= h >> 13;
  h *= 0xC2B2AE35u;
  return h ^ (h >> 16);
}

/* nb == 0 (a zero-capacity table) has no bucket and no t[0] to hold the
 * seed: home 0, and the probe loops below never run. */
static usz conntable_home(const conntable* t, wired_span c, usz nb) {
  return nb ? conntable_hash(c, t[0].hseed) % nb : 0;
}

static const u16* conntable_bucket_at(const conntable* t, usz b) {
  return &t[b / CONNTABLE_HB].hix[b % CONNTABLE_HB];
}

static u16* conntable_bucket(conntable* t, usz b) {
  return (u16*)conntable_bucket_at(t, b);
}

/* Linear probing; terminates because the load is <= 3/4 (CONNTABLE_HB): a
 * slot's buckets, those of its last connection included, are at most one per
 * CID, since replacing one and reusing the slot rebuild the index. */
static void conntable_index_put(conntable* t, usz cap, wired_span c, usz i) {
  usz nb = cap * CONNTABLE_HB;
  usz b  = conntable_home(t, c, nb);
  while (*conntable_bucket(t, b)) {
    b = b + 1 < nb ? b + 1 : 0;
  }
  *conntable_bucket(t, b) = (u16)(i + 1);
}

void conntable_index_add(conntable* t, usz cap, usz i, int k) {
  if (conntable_has(&t[i], k)) {
    conntable_index_put(t, cap, wired_span_of(t[i].cid[k], t[i].cid_len[k]), i);
  }
}

static void conntable_index_slot(conntable* t, usz cap, usz i) {
  if (!t[i].live) {
    return;
  }
  for (int k = 0; k < CONNTABLE_IDS; k++) {
    conntable_index_add(t, cap, i, k);
  }
}

/* Rebuild the whole index from the live slots (see conntable.h shortcut). */
void conntable_reindex(conntable* t, usz cap) {
  for (usz b = 0; b < cap * CONNTABLE_HB; b++) {
    *conntable_bucket(t, b) = 0;
  }
  for (usz i = 0; i < cap; i++) {
    conntable_index_slot(t, cap, i);
  }
}

void conntable_seed(conntable* t, usz cap, u32 seed) {
  if (cap) {
    t[0].hseed = seed;
  }
  conntable_reindex(t, cap);
}

/* The path of CID k (conntable.cid's order). */
static u8 conntable_path(int k) { return (u8)(k ? (k - 1) / 2 : 0); }

/* One probe step: 1 at a match, now in *h, and at an empty bucket (end of
 * chain); 0 to keep probing. */
static int conntable_probe(
    const conntable* t, usz b, wired_span want, conntable_hit* h) {
  u16 e = *conntable_bucket_at(t, b);
  int k;
  if (!e) {
    return 1;
  }
  k = conntable_match(&t[e - 1], want);
  if (k == CONNTABLE_IDS) {
    return 0;
  }
  *h = (conntable_hit){e - 1, conntable_path(k)};
  return 1;
}

conntable_hit conntable_find(
    const conntable* t, usz cap, const u8* dcid, u8 dcid_len) {
  wired_span    want = wired_span_of(dcid, dcid_len);
  usz           nb   = cap * CONNTABLE_HB;
  usz           home = conntable_home(t, want, nb);
  conntable_hit h    = {-1, 0};
  usz           k    = 0;
  while (k < nb && !conntable_probe(t, (home + k) % nb, want, &h)) {
    k++;
  }
  return h;
}
